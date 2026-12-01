from collections import deque
import threading
import time

from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, DNS
from scapy.layers.inet6 import _ICMPv6 as ICMPv6


WINDOW_SECONDS = 30

_lock = threading.Lock()
_started_at = time.time()
_last_second = int(_started_at)
_windows = deque(maxlen=WINDOW_SECONDS)
_current = None


def _new_window(second):
    return {
        "second": second,
        "packets": 0,
        "bytes": 0,
        "ips": set(),
        "destinations": set(),
        "ports": set(),
        "tcp_connections": set(),
        "udp_flows": set(),
        "icmp_packets": 0,
        "syn": 0,
        "rst": 0,
        "arp_packets": 0,
        "ipv6_packets": 0,
        "dns_packets": 0,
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


def record_packet(packet):
    now_second = int(time.time())

    with _lock:
        _rotate(now_second)
        window = _current
        packet_size = len(packet)
        window["packets"] += 1
        window["bytes"] += packet_size

        if ARP in packet:
            window["arp_packets"] += 1
            return

        ip = packet[IP] if IP in packet else packet[IPv6] if IPv6 in packet else None
        if ip is None:
            return

        window["ips"].add(ip.src)
        window["ips"].add(ip.dst)
        window["destinations"].add(ip.dst)

        if IPv6 in packet:
            window["ipv6_packets"] += 1

        if ICMP in packet or ICMPv6 in packet:
            window["icmp_packets"] += 1

        if TCP in packet:
            tcp = packet[TCP]
            window["ports"].add(int(tcp.sport))
            window["ports"].add(int(tcp.dport))
            window["tcp_connections"].add(
                (ip.src, int(tcp.sport), ip.dst, int(tcp.dport))
            )
            flags = int(tcp.flags)
            if flags & 0x02:
                window["syn"] += 1
            if flags & 0x04:
                window["rst"] += 1

        elif UDP in packet:
            udp = packet[UDP]
            window["ports"].add(int(udp.sport))
            window["ports"].add(int(udp.dport))
            window["udp_flows"].add(
                (ip.src, int(udp.sport), ip.dst, int(udp.dport))
            )
            if DNS in packet or int(udp.sport) == 53 or int(udp.dport) == 53:
                window["dns_packets"] += 1


def _snapshot_window(window):
    return {
        "packets": window["packets"],
        "bytes": window["bytes"],
        "unique_ips": len(window["ips"]),
        "unique_destinations": len(window["destinations"]),
        "unique_ports": len(window["ports"]),
        "tcp_connections": len(window["tcp_connections"]),
        "udp_flows": len(window["udp_flows"]),
        "icmp_packets": window["icmp_packets"],
        "syn": window["syn"],
        "rst": window["rst"],
        "arp_packets": window["arp_packets"],
        "ipv6_packets": window["ipv6_packets"],
        "dns_packets": window["dns_packets"],
    }


def get_baseline():
    now_second = int(time.time())

    with _lock:
        _rotate(now_second)

        windows = list(_windows)
        if _current is not None and _current["packets"]:
            windows.append(_current)

        if not windows:
            return {
                "window_seconds": 0,
                "packets_per_sec": 0.0,
                "bytes_per_sec": 0.0,
                "tcp_connections_per_min": 0.0,
                "udp_flows_per_min": 0.0,
                "packets_sec": 0.0,
                "bytes_sec": 0.0,
                "tcp_connections_min": 0.0,
                "udp_flows_min": 0.0,
                "unique_ips": 0,
                "unique_destinations": 0,
                "unique_ports": 0,
                "icmp_packets": 0,
                "syn_per_sec": 0.0,
                "rst_per_sec": 0.0,
                "syn_sec": 0.0,
                "rst_sec": 0.0,
                "arp_packets": 0,
                "ipv6_packets": 0,
                "dns_packets": 0,
            }

        snapshots = [_snapshot_window(item) for item in windows]
        seconds = max(1, len(snapshots))

        packets_per_sec = sum(x["packets"] for x in snapshots) / seconds
        bytes_per_sec = sum(x["bytes"] for x in snapshots) / seconds
        tcp_connections_per_min = sum(x["tcp_connections"] for x in snapshots) / seconds * 60
        udp_flows_per_min = sum(x["udp_flows"] for x in snapshots) / seconds * 60
        syn_per_sec = sum(x["syn"] for x in snapshots) / seconds
        rst_per_sec = sum(x["rst"] for x in snapshots) / seconds

        return {
            "window_seconds": seconds,
            "packets_per_sec": packets_per_sec,
            "bytes_per_sec": bytes_per_sec,
            "tcp_connections_per_min": tcp_connections_per_min,
            "udp_flows_per_min": udp_flows_per_min,
            "packets_sec": packets_per_sec,
            "bytes_sec": bytes_per_sec,
            "tcp_connections_min": tcp_connections_per_min,
            "udp_flows_min": udp_flows_per_min,
            "unique_ips": len(set().union(*(item["ips"] for item in windows))),
            "unique_destinations": len(set().union(*(item["destinations"] for item in windows))),
            "unique_ports": len(set().union(*(item["ports"] for item in windows))),
            "icmp_packets": sum(x["icmp_packets"] for x in snapshots),
            "syn_per_sec": syn_per_sec,
            "rst_per_sec": rst_per_sec,
            "syn_sec": syn_per_sec,
            "rst_sec": rst_per_sec,
            "arp_packets": sum(x["arp_packets"] for x in snapshots),
            "ipv6_packets": sum(x["ipv6_packets"] for x in snapshots),
            "dns_packets": sum(x["dns_packets"] for x in snapshots),
        }


def reset():
    global _started_at, _last_second, _current

    with _lock:
        _started_at = time.time()
        _last_second = int(_started_at)
        _windows.clear()
        _current = None
