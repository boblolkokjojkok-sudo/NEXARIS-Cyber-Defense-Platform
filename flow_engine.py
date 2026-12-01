"""Generic network flow tracking.

The Flow Engine is intentionally metadata-only. It does not inspect or store
application payloads. Existing TCP analysis remains the authoritative source
for detailed TCP lifecycle/reliability information; this module provides a
protocol-neutral flow model around it.
"""

from hashlib import sha1
import time

import state


FLOW_VERSION = 1


def safe_int_port(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0

def make_flow_key(src_ip, src_port, dst_ip, dst_port, protocol):
    """Return a direction-independent 5-tuple style flow key."""
    left = (str(src_ip), safe_int_port(src_port))
    right = (str(dst_ip), int(dst_port or 0))
    endpoints = tuple(sorted((left, right)))
    return endpoints[0], endpoints[1], str(protocol).upper()


def flow_id_from_key(key, sensor_id=None):
    """Return a sensor-scoped deterministic flow identifier."""
    raw = repr(key).encode("utf-8", errors="replace")
    digest = sha1(raw).hexdigest()[:16]
    if sensor_id is None:
        return digest
    sid = str(sensor_id or "local")
    return f"{sid}:{digest}"


def _packet_flow_parts(packet):
    try:
        from scapy.all import IP, IPv6, TCP, UDP, ICMP
    except Exception:
        return None

    if IP in packet:
        ip = packet[IP]
    elif IPv6 in packet:
        ip = packet[IPv6]
    else:
        return None

    if TCP in packet:
        tcp = packet[TCP]
        return ip.src, int(tcp.sport), ip.dst, int(tcp.dport), "TCP"

    if UDP in packet:
        udp = packet[UDP]
        return ip.src, int(udp.sport), ip.dst, int(udp.dport), "UDP"

    if ICMP in packet:
        icmp = packet[ICMP]
        return ip.src, 0, ip.dst, 0, "ICMP"

    # ICMPv6 is imported lazily because Scapy keeps its implementation in inet6.
    try:
        from scapy.layers.inet6 import _ICMPv6 as ICMPv6
        if ICMPv6 in packet:
            return ip.src, 0, ip.dst, 0, "ICMPv6"
    except Exception:
        pass

    return None


def record_packet(packet, direction="OTHER", packet_size=None, tcp_data=None, timestamp=None):
    """Record one observed packet in the generic flow table.

    The function is deliberately safe to call for every captured packet. ARP,
    non-IP packets and unsupported protocols simply return ``None``.
    """
    parts = _packet_flow_parts(packet)
    if parts is None:
        return None

    src_ip, src_port, dst_ip, dst_port, protocol = parts
    key = make_flow_key(src_ip, src_port, dst_ip, dst_port, protocol)
    now = time.time() if timestamp is None else float(timestamp)
    size = len(packet) if packet_size is None else int(packet_size)

    with state.stats_lock:
        flow = state.flows.get(key)
        if flow is None:
            flow = {
                "flow_version": FLOW_VERSION + 1,
                "sensor_id": getattr(state, "sensor_id", "local"),
                "flow_id": flow_id_from_key(key, getattr(state, "sensor_id", "local")),
                "key": key,
                "protocol": protocol,
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "start_time": now,
                "last_seen": now,
                "duration": 0.0,
                "packets": 0,
                "bytes": 0,
                "tx_packets": 0,
                "tx_bytes": 0,
                "rx_packets": 0,
                "rx_bytes": 0,
                "other_packets": 0,
                "other_bytes": 0,
                "state": "UNKNOWN",
                "tcp_flags": {},
                "handshake_complete": False,
                "retransmissions": 0,
                "duplicate_acks": 0,
                "rtt_samples": 0,
                "process_status": "UNKNOWN",
                "process_id": None,
                "pid": None,
                "process_name": "UNKNOWN",
                "executable": "UNKNOWN",
                "application": "UNKNOWN",
                "tls_sni": None,
                "tls_fingerprint": None,
                "dns_domain": None,
            }
            state.flows[key] = flow

        flow["last_seen"] = now
        flow["duration"] = max(0.0, now - flow["start_time"])
        flow["packets"] += 1
        flow["bytes"] += size

        if direction == "TX":
            flow["tx_packets"] += 1
            flow["tx_bytes"] += size
        elif direction == "RX":
            flow["rx_packets"] += 1
            flow["rx_bytes"] += size
        else:
            flow["other_packets"] += 1
            flow["other_bytes"] += size

        if protocol == "TCP" and tcp_data is not None:
            flow["state"] = tcp_data.get("state", "UNKNOWN")
            flow["handshake_complete"] = bool(tcp_data.get("handshake_complete", False))
            flow["retransmissions"] = int(tcp_data.get("retransmissions", 0))
            flow["duplicate_acks"] = int(tcp_data.get("duplicate_acks", 0))
            flow["rtt_samples"] = len(tcp_data.get("rtt_samples", []))

        return key


def update_tcp_metadata(key, tcp_data):
    """Synchronize generic flow metadata with the existing TCP analyzer."""
    if key is None or tcp_data is None:
        return

    with state.stats_lock:
        flow = state.flows.get(key)
        if flow is None:
            return
        flow["state"] = tcp_data.get("state", "UNKNOWN")
        flow["handshake_complete"] = bool(tcp_data.get("handshake_complete", False))
        flow["retransmissions"] = int(tcp_data.get("retransmissions", 0))
        flow["duplicate_acks"] = int(tcp_data.get("duplicate_acks", 0))
        flow["rtt_samples"] = len(tcp_data.get("rtt_samples", []))


def get_flow(key):
    with state.stats_lock:
        return state.flows.get(key)


def snapshot(limit=None):
    """Return a detached list of current flows, newest activity first."""
    with state.stats_lock:
        flows = [dict(flow) for flow in state.flows.values()]

    flows.sort(key=lambda item: item["last_seen"], reverse=True)
    if limit is not None:
        return flows[:int(limit)]
    return flows


def update_metadata(key, metadata):
    if key is None or not metadata:
        return
    with state.stats_lock:
        flow = state.flows.get(key)
        if flow is None:
            return
        for name in ("process_status", "process_id", "pid", "process_name", "executable", "application", "tls_sni", "tls_fingerprint", "dns_domain"):
            if name in metadata:
                flow[name] = metadata[name]


def cleanup_stale(idle_timeout=300, max_remove=5000, now=None):
    """Remove inactive flow/connection state to keep long-running sensors bounded."""
    now = time.time() if now is None else float(now)
    cutoff = now - max(1, float(idle_timeout))
    removed = 0
    with state.stats_lock:
        stale_keys = [
            key for key, flow in state.flows.items()
            if float(flow.get("last_seen", 0)) < cutoff
        ][:max(1, int(max_remove))]
        for key in stale_keys:
            state.flows.pop(key, None)
            state.connections.pop(key, None)
            state.tcp_connections.pop(key, None)
            state.analytics_flow_first_seen.pop(key, None)
            removed += 1
    return removed
