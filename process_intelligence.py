"""Process-centric network intelligence built from deterministic local correlation.

No payload is stored. A process is included only when psutil correlation can
match a local socket deterministically; otherwise the flow remains UNKNOWN.
"""
from collections import Counter
from hashlib import sha256
import threading
import time

import config_manager
import state

_lock = threading.RLock()
_records = {}
_history = []
MAX_HISTORY = 5000


def reset():
    with _lock:
        _records.clear()
        _history.clear()


def _key(info):
    pid = info.get("pid")
    return int(pid) if pid is not None else None


def process_id_from_info(info, sensor_id=None):
    """Return a deterministic runtime-process ID.

    PID alone is reusable. Combining sensor identity, PID, and the process
    creation timestamp keeps the ID stable for one observed process lifetime.
    """
    if not info or info.get("pid") is None:
        return None
    sid = str(sensor_id or getattr(state, "sensor_id", "local") or "local")
    pid = int(info["pid"])
    create_time = info.get("create_time")
    start_marker = f"{float(create_time):.6f}" if create_time is not None else "UNKNOWN_START"
    digest = sha256(f"{sid}|{pid}|{start_marker}".encode("utf-8")).hexdigest()[:20]
    return f"{sid}:{digest}"


def observe_flow(flow, process_info=None):
    """Update process intelligence for a newly observed or updated flow."""
    if not flow or not process_info or process_info.get("status") != "MATCHED":
        return None
    pid = _key(process_info)
    if pid is None:
        return None
    now = time.time()
    process_name = process_info.get("process_name") or "UNKNOWN"
    executable = process_info.get("executable") or "UNKNOWN"
    process_id = process_info.get("process_id") or process_id_from_info(process_info)
    with _lock:
        record = _records.get(pid)
        if record is None:
            record = {
                "process_id": process_id,
                "sensor_id": getattr(state, "sensor_id", "local"),
                "pid": pid,
                "process_name": process_name,
                "executable": executable,
                "parent_pid": process_info.get("parent_pid"),
                "create_time": process_info.get("create_time"),
                "local_ip": process_info.get("local_ip"),
                "first_seen": now,
                "last_seen": now,
                "flows": 0,
                "packets": 0,
                "bytes": 0,
                "tx_packets": 0,
                "tx_bytes": 0,
                "rx_packets": 0,
                "rx_bytes": 0,
                "protocols": Counter(),
                "remote_ips": Counter(),
                "remote_ports": Counter(),
                "applications": Counter(),
            }
            _records[pid] = record
        record["last_seen"] = now
        record["flows"] += 1
        record["protocols"][flow.get("protocol", "UNKNOWN")] += 1
        remote_ip = process_info.get("remote_ip")
        remote_port = process_info.get("remote_port")
        if remote_ip:
            record["remote_ips"][remote_ip] += 1
        if remote_port:
            record["remote_ports"][int(remote_port)] += 1
        app = flow.get("application")
        if app and app != "UNKNOWN":
            record["applications"][app] += 1
        max_history = int(config_manager.load_config().get("process", {}).get("max_history", MAX_HISTORY))
        _history.append({
            "timestamp": now,
            "process_id": process_id,
            "pid": pid,
            "process_name": process_name,
            "flow_id": flow.get("flow_id"),
            "protocol": flow.get("protocol"),
            "remote_ip": remote_ip,
            "remote_port": remote_port,
        })
        if len(_history) > max_history:
            del _history[:len(_history) - max_history]
        return pid


def observe_packet(flow, packet_size, direction="OTHER"):
    """Add one packet to an already correlated process without double-counting the flow."""
    if not flow or flow.get("process_status") != "MATCHED" or flow.get("pid") is None:
        return
    pid = int(flow["pid"])
    with _lock:
        record = _records.get(pid)
        if record is None:
            return
        size = int(packet_size)
        record["packets"] += 1
        record["bytes"] += size
        if direction == "TX":
            record["tx_packets"] += 1
            record["tx_bytes"] += size
        elif direction == "RX":
            record["rx_packets"] += 1
            record["rx_bytes"] += size
        record["last_seen"] = time.time()


def snapshot():
    with _lock:
        result = []
        for record in _records.values():
            item = dict(record)
            for key in ("protocols", "remote_ips", "remote_ports", "applications"):
                item[key] = record[key].most_common(50)
            result.append(item)
        return sorted(result, key=lambda item: item["bytes"], reverse=True)


def history(limit=500):
    with _lock:
        return [dict(item) for item in _history[-int(limit):]]


def get(pid):
    with _lock:
        record = _records.get(int(pid))
        if record is None:
            return None
        item = dict(record)
        for key in ("protocols", "remote_ips", "remote_ports", "applications"):
            item[key] = record[key].most_common(50)
        return item
