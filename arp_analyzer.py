# прочек ARP

from collections import deque
import time
import threading

from scapy.all import ARP

import state
from security_events import add_event, create_event


WINDOW_SECONDS = 30
_lock = threading.Lock()
_request_times = deque()
_reply_times = deque()
_last_alert = {}


def _purge(now):
    border = now - WINDOW_SECONDS
    while _request_times and _request_times[0] < border:
        _request_times.popleft()
    while _reply_times and _reply_times[0] < border:
        _reply_times.popleft()


def _emit_anomaly(ip_address, macs, now):
    key = ("arp_mapping", ip_address)
    last = _last_alert.get(key, 0)
    if now - last < WINDOW_SECONDS:
        return

    _last_alert[key] = now

    event = create_event(
        "Possible ARP mapping anomaly",
        "MEDIUM",
        "Один IPv4-адрес наблюдается с несколькими MAC-адресами; требуется проверка.",
        source_ip=ip_address,
        evidence=[
            f"Observed MAC addresses: {len(macs)}",
            f"MAC list: {', '.join(sorted(macs)[:5])}",
        ]
    )
    add_event(event)


def analyze_packet(packet):
    if ARP not in packet:
        return

    arp = packet[ARP]
    now = time.time()

    with _lock:
        _purge(now)

        with state.security_lock:
            state.arp_packets += 1

            if int(arp.op) == 1:
                state.arp_requests += 1
                _request_times.append(now)
            elif int(arp.op) == 2:
                state.arp_replies += 1
                _reply_times.append(now)

            psrc = str(getattr(arp, "psrc", ""))
            pdst = str(getattr(arp, "pdst", ""))
            hwsrc = str(getattr(arp, "hwsrc", ""))

            if psrc and hwsrc:
                state.arp_ip_macs[psrc].add(hwsrc)
                if len(state.arp_ip_macs[psrc]) > 1:
                    macs = set(state.arp_ip_macs[psrc])
                else:
                    macs = set()
            else:
                macs = set()

            if psrc or pdst:
                state.arp_pairs[(psrc, pdst, int(arp.op))] += 1

        if macs:
            _emit_anomaly(psrc, macs, now)


def get_snapshot():
    with state.security_lock:
        return {
            "packets": state.arp_packets,
            "requests": state.arp_requests,
            "replies": state.arp_replies,
            "ip_mappings": {
                ip: sorted(macs)
                for ip, macs in state.arp_ip_macs.items()
            },
        }


def reset():
    with _lock:
        _request_times.clear()
        _reply_times.clear()
        _last_alert.clear()
