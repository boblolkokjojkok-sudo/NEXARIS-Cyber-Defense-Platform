"""Advanced passive network analytics for Network Analyzer v27.

This module is metadata-only. It derives traffic-shape metrics from packets and
existing flows; it never invents network facts and never stores packet payloads.
"""

from collections import Counter, defaultdict, deque
from math import log2
import time

import state

WINDOW_SECONDS = 300
MAX_FLOW_HISTORY = 5000
MAX_HOUR_HISTORY = 24 * 7
_last_cleanup_second = 0
IDLE_FLOW_SECONDS = 60
BURST_WINDOW_SECONDS = 10
BURST_MIN_PACKETS = 100
BURST_MIN_BYTES = 256 * 1024


def _ensure():
    if not hasattr(state, "analytics_packet_sizes"):
        state.analytics_packet_sizes = Counter()
        state.analytics_protocol_packets = Counter()
        state.analytics_protocol_bytes = Counter()
        state.analytics_direction_packets = Counter()
        state.analytics_direction_bytes = Counter()
        state.analytics_new_flows = Counter()
        state.analytics_second_buckets = {}
        state.analytics_hour_buckets = Counter()
        state.analytics_flow_first_seen = {}
        state.analytics_flow_history = deque(maxlen=MAX_FLOW_HISTORY)
        state.analytics_last_update = None


def _size_bucket(size):
    if size < 64:
        return "0-63"
    if size < 128:
        return "64-127"
    if size < 256:
        return "128-255"
    if size < 512:
        return "256-511"
    if size < 1024:
        return "512-1023"
    if size < 1500:
        return "1024-1499"
    if size < 9000:
        return "1500-8999"
    return "9000+"


def _entropy(counter):
    total = sum(counter.values())
    if total <= 0:
        return 0.0
    return -sum((n / total) * log2(n / total) for n in counter.values() if n)


def record_packet(packet, direction="OTHER", packet_size=None):
    """Record derived traffic-shape metadata for one packet."""
    _ensure()
    try:
        from scapy.all import IP, IPv6, TCP, UDP, ICMP
        from scapy.layers.inet6 import _ICMPv6 as ICMPv6
    except Exception:
        return

    ip = packet[IP] if IP in packet else packet[IPv6] if IPv6 in packet else None
    if ip is None:
        return

    size = int(len(packet) if packet_size is None else packet_size)
    protocol = "OTHER"
    if TCP in packet:
        protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMP in packet:
        protocol = "ICMP"
    elif ICMPv6 in packet:
        protocol = "ICMPv6"

    now = time.time()
    second = int(now)
    hour = time.strftime("%Y-%m-%d %H", time.localtime(now))

    with state.stats_lock:
        state.analytics_packet_sizes[_size_bucket(size)] += 1
        state.analytics_protocol_packets[protocol] += 1
        state.analytics_protocol_bytes[protocol] += size
        state.analytics_direction_packets[direction] += 1
        state.analytics_direction_bytes[direction] += size
        state.analytics_hour_buckets[hour] += 1

        bucket = state.analytics_second_buckets.setdefault(
            second,
            {"packets": 0, "bytes": 0, "tcp": 0, "udp": 0, "syn": 0, "rst": 0},
        )
        bucket["packets"] += 1
        bucket["bytes"] += size
        bucket[protocol.lower()] = bucket.get(protocol.lower(), 0) + 1
        if TCP in packet:
            flags = int(packet[TCP].flags)
            if flags & 0x02:
                bucket["syn"] += 1
            if flags & 0x04:
                bucket["rst"] += 1

        state.analytics_last_update = now

        # Keep second buckets bounded. Cleanup is amortized once per second
        # instead of scanning the dictionary for every packet.
        global _last_cleanup_second
        if second != _last_cleanup_second:
            _last_cleanup_second = second
            cutoff = second - WINDOW_SECONDS
            stale = [key for key in state.analytics_second_buckets if key < cutoff]
            for key in stale:
                state.analytics_second_buckets.pop(key, None)


def record_flow(flow):
    """Record flow lifecycle metrics when a flow is first observed."""
    _ensure()
    if not flow:
        return
    flow_id = flow.get("flow_id")
    if not flow_id:
        return
    with state.stats_lock:
        if flow_id in state.analytics_flow_first_seen:
            return
        state.analytics_flow_first_seen[flow_id] = flow.get("start_time", time.time())
        while len(state.analytics_flow_first_seen) > MAX_FLOW_HISTORY:
            oldest_id = next(iter(state.analytics_flow_first_seen))
            state.analytics_flow_first_seen.pop(oldest_id, None)
        state.analytics_new_flows[flow.get("protocol", "UNKNOWN")] += 1
        state.analytics_flow_history.append({
            "flow_id": flow_id,
            "protocol": flow.get("protocol", "UNKNOWN"),
            "src_ip": flow.get("src_ip"),
            "dst_ip": flow.get("dst_ip"),
            "src_port": flow.get("src_port", 0),
            "dst_port": flow.get("dst_port", 0),
            "start_time": flow.get("start_time"),
        })


def _current_buckets():
    _ensure()
    with state.stats_lock:
        return {k: dict(v) for k, v in state.analytics_second_buckets.items()}


def snapshot():
    """Return a detached analytics snapshot."""
    _ensure()
    now = time.time()
    with state.stats_lock:
        packet_sizes = state.analytics_packet_sizes.copy()
        protocol_packets = state.analytics_protocol_packets.copy()
        protocol_bytes = state.analytics_protocol_bytes.copy()
        direction_packets = state.analytics_direction_packets.copy()
        direction_bytes = state.analytics_direction_bytes.copy()
        new_flows = state.analytics_new_flows.copy()
        hour_buckets = state.analytics_hour_buckets.copy()
        seconds = {k: dict(v) for k, v in state.analytics_second_buckets.items()}
        flow_history = list(state.analytics_flow_history)
        last_update = state.analytics_last_update

    recent = [v for k, v in seconds.items() if k >= int(now) - WINDOW_SECONDS + 1]
    total_packets = sum(v["packets"] for v in recent)
    total_bytes = sum(v["bytes"] for v in recent)
    duration = max(1, min(WINDOW_SECONDS, len(recent) or 1))
    packets_per_sec = total_packets / duration
    bytes_per_sec = total_bytes / duration

    burst = [
        v for k, v in seconds.items()
        if k >= int(now) - BURST_WINDOW_SECONDS + 1
    ]
    burst_packets = sum(v["packets"] for v in burst)
    burst_bytes = sum(v["bytes"] for v in burst)
    burst_detected = burst_packets >= BURST_MIN_PACKETS or burst_bytes >= BURST_MIN_BYTES

    protocol_entropy = _entropy(protocol_packets)
    # These counters are deliberately based on observed metadata only.
    destination_counter = Counter()
    source_counter = Counter()
    port_counter = Counter()
    for item in flow_history:
        if item.get("dst_ip"):
            destination_counter[item["dst_ip"]] += 1
        if item.get("src_ip"):
            source_counter[item["src_ip"]] += 1
        if item.get("dst_port"):
            port_counter[int(item["dst_port"])] += 1

    idle_flows = []
    flow_rows = []
    try:
        import flow_engine
        flow_rows = flow_engine.snapshot()
        for flow in flow_rows:
            idle = max(0.0, now - float(flow.get("last_seen", now)))
            if idle >= IDLE_FLOW_SECONDS:
                idle_flows.append({
                    "flow_id": flow.get("flow_id"),
                    "protocol": flow.get("protocol"),
                    "src_ip": flow.get("src_ip"),
                    "dst_ip": flow.get("dst_ip"),
                    "src_port": flow.get("src_port"),
                    "dst_port": flow.get("dst_port"),
                    "idle_seconds": idle,
                })
    except Exception:
        idle_flows = []

    flow_durations = []
    flow_rates = []
    try:
        for flow in flow_rows:
            d = max(0.0, float(flow.get("duration", 0.0)))
            if d > 0:
                flow_durations.append(d)
                flow_rates.append({
                    "flow_id": flow.get("flow_id"),
                    "bytes_per_sec": flow.get("bytes", 0) / d,
                    "packets_per_sec": flow.get("packets", 0) / d,
                })
    except Exception:
        pass

    flow_durations.sort(reverse=True)
    flow_rates.sort(key=lambda x: x["bytes_per_sec"], reverse=True)

    return {
        "window_seconds": WINDOW_SECONDS,
        "packets_per_sec": packets_per_sec,
        "bytes_per_sec": bytes_per_sec,
        "packet_size_distribution": packet_sizes.most_common(),
        "protocol_packets": protocol_packets.most_common(),
        "protocol_bytes": protocol_bytes.most_common(),
        "direction_packets": direction_packets.most_common(),
        "direction_bytes": direction_bytes.most_common(),
        "new_flows": new_flows.most_common(),
        "connection_churn_per_minute": sum(new_flows.values()) / max(1, WINDOW_SECONDS / 60),
        "traffic_burst": {
            "detected": burst_detected,
            "window_seconds": BURST_WINDOW_SECONDS,
            "packets": burst_packets,
            "bytes": burst_bytes,
        },
        "idle_flow_count": len(idle_flows),
        "idle_flows": sorted(idle_flows, key=lambda x: x["idle_seconds"], reverse=True)[:20],
        "duration": {
            "count": len(flow_durations),
            "max": max(flow_durations) if flow_durations else 0.0,
            "average": sum(flow_durations) / len(flow_durations) if flow_durations else 0.0,
        },
        "top_flow_rates": flow_rates[:20],
        "entropy": {
            "protocol": protocol_entropy,
            "source": _entropy(source_counter),
            "destination": _entropy(destination_counter),
            "port": _entropy(port_counter),
        },
        "hourly_activity": hour_buckets.most_common(24),
        "last_update": last_update,
    }


def reset():
    _ensure()
    with state.stats_lock:
        state.analytics_packet_sizes.clear()
        state.analytics_protocol_packets.clear()
        state.analytics_protocol_bytes.clear()
        state.analytics_direction_packets.clear()
        state.analytics_direction_bytes.clear()
        state.analytics_new_flows.clear()
        state.analytics_second_buckets.clear()
        state.analytics_hour_buckets.clear()
        state.analytics_flow_first_seen.clear()
        state.analytics_flow_history.clear()
        state.analytics_last_update = None
