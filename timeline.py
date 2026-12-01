# таймлайн трафика

from collections import deque
import threading
import time

from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, DNS
from scapy.layers.inet6 import _ICMPv6 as ICMPv6

try:
    from scapy.packet import Raw
except Exception:
    Raw = None


WINDOW_SECONDS = 60
_lock = threading.Lock()
_last_second = int(time.time())
_current = None
_windows = deque(maxlen=WINDOW_SECONDS)


def _new_window(second):
    return {
        "second": second,
        "packets": 0,
        "bytes": 0,
        "tcp": 0,
        "udp": 0,
        "syn": 0,
        "rst": 0,
        "dns": 0,
        "tls": 0,
        "http": 0,
        "connections": set(),
        "hosts": set(),
        "ports": set(),
        "arp": 0,
        "ipv6": 0,
        "icmp": 0,
    }


def _rotate(now_second):
    global _last_second, _current

    if _current is None:
        _current = _new_window(now_second)
        _last_second = now_second
        return

    while _last_second < now_second:
        _windows.append(_current)
        _last_second += 1
        _current = _new_window(_last_second)


def _payload_is_http(packet):
    if Raw is None or Raw not in packet:
        return False

    try:
        text = bytes(packet[Raw].load[:256]).decode("latin-1", errors="ignore")
    except Exception:
        return False

    first = text.split("\r\n", 1)[0]
    return first.startswith((
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ",
        "OPTIONS ", "PATCH ", "CONNECT ", "HTTP/1."
    ))


def _payload_is_tls(packet):
    if Raw is None or Raw not in packet:
        return False

    try:
        payload = bytes(packet[Raw].load[:5])
    except Exception:
        return False

    return len(payload) >= 5 and payload[0] == 22


def record_packet(packet):
    now_second = int(time.time())

    with _lock:
        _rotate(now_second)
        window = _current
        packet_size = len(packet)
        window["packets"] += 1
        window["bytes"] += packet_size

        if ARP in packet:
            window["arp"] += 1
            return

        ip = packet[IP] if IP in packet else packet[IPv6] if IPv6 in packet else None
        if ip is None:
            return

        window["hosts"].add(ip.src)
        window["hosts"].add(ip.dst)

        if IPv6 in packet:
            window["ipv6"] += 1

        if ICMP in packet or ICMPv6 in packet:
            window["icmp"] += 1

        if TCP in packet:
            tcp = packet[TCP]
            window["tcp"] += 1
            window["ports"].add(int(tcp.sport))
            window["ports"].add(int(tcp.dport))
            window["connections"].add(
                (ip.src, int(tcp.sport), ip.dst, int(tcp.dport), "TCP")
            )
            flags = int(tcp.flags)
            if flags & 0x02:
                window["syn"] += 1
            if flags & 0x04:
                window["rst"] += 1
            if int(tcp.sport) == 443 or int(tcp.dport) == 443:
                if _payload_is_tls(packet):
                    window["tls"] += 1
            if int(tcp.sport) == 80 or int(tcp.dport) == 80:
                if _payload_is_http(packet):
                    window["http"] += 1

        elif UDP in packet:
            udp = packet[UDP]
            window["udp"] += 1
            window["ports"].add(int(udp.sport))
            window["ports"].add(int(udp.dport))
            window["connections"].add(
                (ip.src, int(udp.sport), ip.dst, int(udp.dport), "UDP")
            )
            if DNS in packet or int(udp.sport) == 53 or int(udp.dport) == 53:
                window["dns"] += 1


def get_snapshot(seconds=30):
    now_second = int(time.time())

    with _lock:
        _rotate(now_second)
        windows = list(_windows)
        if _current is not None and _current["packets"]:
            windows.append(_current)

        if seconds > 0:
            windows = windows[-seconds:]

        result = []
        for item in windows:
            result.append({
                "second": item["second"],
                "packets": item["packets"],
                "bytes": item["bytes"],
                "tcp": item["tcp"],
                "udp": item["udp"],
                "syn": item["syn"],
                "rst": item["rst"],
                "dns": item["dns"],
                "tls": item["tls"],
                "http": item["http"],
                "connections": len(item["connections"]),
                "hosts": len(item["hosts"]),
                "ports": len(item["ports"]),
                "arp": item["arp"],
                "ipv6": item["ipv6"],
                "icmp": item["icmp"],
            })
        return result


def get_current_rates(seconds=10):
    items = get_snapshot(seconds)
    divisor = max(1, len(items))

    return {
        "packets_per_sec": sum(x["packets"] for x in items) / divisor,
        "bytes_per_sec": sum(x["bytes"] for x in items) / divisor,
        "syn_per_sec": sum(x["syn"] for x in items) / divisor,
        "rst_per_sec": sum(x["rst"] for x in items) / divisor,
        "dns_per_sec": sum(x["dns"] for x in items) / divisor,
        "tls_per_sec": sum(x["tls"] for x in items) / divisor,
        "http_per_sec": sum(x["http"] for x in items) / divisor,
        "connections_per_sec": sum(x["connections"] for x in items) / divisor,
        "arp_per_sec": sum(x["arp"] for x in items) / divisor,
        "ipv6_per_sec": sum(x["ipv6"] for x in items) / divisor,
    }


def get_peaks(seconds=60):
    items = get_snapshot(seconds)
    if not items:
        return {
            "packets": None,
            "bytes": None,
            "syn": None,
            "rst": None,
        }

    return {
        "packets": max(items, key=lambda item: item["packets"]),
        "bytes": max(items, key=lambda item: item["bytes"]),
        "syn": max(items, key=lambda item: item["syn"]),
        "rst": max(items, key=lambda item: item["rst"]),
    }


def sparkline(values, width=30):
    if not values:
        return "-"

    values = list(values)[-width:]
    if not values:
        return "-"

    chars = " .:-=+*#%@"
    minimum = min(values)
    maximum = max(values)

    if maximum == minimum:
        index = min(len(chars) - 1, max(1, len(chars) // 2))
        return chars[index] * len(values)

    result = []
    for value in values:
        ratio = (value - minimum) / (maximum - minimum)
        index = int(ratio * (len(chars) - 1))
        result.append(chars[index])
    return "".join(result)


def reset():
    global _last_second, _current

    with _lock:
        _last_second = int(time.time())
        _current = None
        _windows.clear()
