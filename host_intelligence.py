"""Host-centric network inventory and observed behavior."""
from collections import Counter
from hashlib import sha1
import threading
import time

import state

_lock = threading.RLock()
_hosts = {}
MAX_HOSTS = 5000


def reset():
    with _lock:
        _hosts.clear()


def _host_id(ip):
    return sha1(str(ip).encode("utf-8", errors="replace")).hexdigest()[:16]


def observe_flow(flow):
    if not flow:
        return
    now = time.time()
    protocol = flow.get("protocol", "UNKNOWN")
    endpoints = (
        (flow.get("src_ip"), flow.get("src_port")),
        (flow.get("dst_ip"), flow.get("dst_port")),
    )
    with _lock:
        for ip, port in endpoints:
            if not ip:
                continue
            record = _hosts.get(ip)
            if record is None:
                if len(_hosts) >= MAX_HOSTS:
                    # Remove the least recently seen host.
                    oldest = min(_hosts, key=lambda value: _hosts[value]["last_seen"])
                    _hosts.pop(oldest, None)
                record = {
                    "host_id": _host_id(ip),
                    "ip": ip,
                    "first_seen": now,
                    "last_seen": now,
                    "flows": 0,
                    "packets": 0,
                    "bytes": 0,
                    "ports": Counter(),
                    "protocols": Counter(),
                    "peers": Counter(),
                }
                _hosts[ip] = record
            record["last_seen"] = now
            record["flows"] += 1
            record["packets"] += int(flow.get("packets", 0))
            record["bytes"] += int(flow.get("bytes", 0))
            if port:
                record["ports"][int(port)] += 1
            record["protocols"][protocol] += 1
            peer = flow.get("dst_ip") if ip == flow.get("src_ip") else flow.get("src_ip")
            if peer:
                record["peers"][peer] += 1


def observe_packet(ip, peer_ip, protocol, port, packet_size):
    """Record one observed IP packet for host traffic counters."""
    if not ip:
        return
    now = time.time()
    with _lock:
        record = _hosts.get(str(ip))
        if record is None:
            if len(_hosts) >= MAX_HOSTS:
                oldest = min(_hosts, key=lambda value: _hosts[value]["last_seen"])
                _hosts.pop(oldest, None)
            record = {
                "host_id": _host_id(ip), "ip": str(ip), "first_seen": now,
                "last_seen": now, "flows": 0, "packets": 0, "bytes": 0,
                "ports": Counter(), "protocols": Counter(), "peers": Counter(),
            }
            _hosts[str(ip)] = record
        record["last_seen"] = now
        record["packets"] += 1
        record["bytes"] += int(packet_size)
        if port:
            record["ports"][int(port)] += 1
        record["protocols"][str(protocol)] += 1
        if peer_ip:
            record["peers"][str(peer_ip)] += 1


def snapshot():
    with _lock:
        result = []
        for record in _hosts.values():
            item = dict(record)
            item["ports"] = record["ports"].most_common(50)
            item["protocols"] = record["protocols"].most_common(20)
            item["peers"] = record["peers"].most_common(50)
            result.append(item)
        return sorted(result, key=lambda item: item["bytes"], reverse=True)


def get(ip):
    with _lock:
        record = _hosts.get(str(ip))
        if record is None:
            return None
        item = dict(record)
        item["ports"] = record["ports"].most_common(50)
        item["protocols"] = record["protocols"].most_common(20)
        item["peers"] = record["peers"].most_common(50)
        return item
