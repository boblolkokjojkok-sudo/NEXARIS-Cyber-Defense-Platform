"""Bounded ML-ready metadata feature extraction; no model or automatic verdict."""
from collections import deque
import math
import threading

_history = deque(maxlen=5000)
_lock = threading.Lock()


def _safe_rate(value, duration):
    return float(value or 0) / max(float(duration or 0), 0.001)


def extract(flow):
    packets = int(flow.get("packets", 0) or 0); bytes_ = int(flow.get("bytes", 0) or 0); duration = float(flow.get("duration", 0) or 0)
    return {
        "flow_id": flow.get("flow_id"), "protocol": flow.get("protocol", "UNKNOWN"), "packets": packets, "bytes": bytes_,
        "duration_seconds": duration, "packets_per_second": _safe_rate(packets, duration), "bytes_per_second": _safe_rate(bytes_, duration),
        "avg_packet_size": bytes_ / max(packets, 1), "tx_ratio": int(flow.get("tx_packets", 0) or 0) / max(packets, 1),
        "rx_ratio": int(flow.get("rx_packets", 0) or 0) / max(packets, 1), "retransmissions": int(flow.get("retransmissions", 0) or 0),
        "duplicate_acks": int(flow.get("duplicate_acks", 0) or 0), "handshake_complete": bool(flow.get("handshake_complete", False)),
        "process_status": flow.get("process_status", "UNKNOWN"), "application": flow.get("application", "UNKNOWN"),
    }


def record(flow):
    if not flow: return None
    row = extract(flow)
    with _lock: _history.append(row)
    return row


def snapshot(limit=500):
    with _lock: return list(_history)[-int(limit):]


def reset():
    with _lock: _history.clear()
