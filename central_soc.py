"""Defensive multi-sensor aggregation for the local SOC API.

The aggregator accepts metadata-only observations from authorized sensors.
It does not execute commands, control sensors, or inspect packet payloads.
"""
from collections import Counter, deque
import threading
import time

import sensor_registry

_lock = threading.RLock()
_events = deque(maxlen=10000)
_flows = deque(maxlen=10000)
_event_keys = Counter()
_sensor_event_counts = Counter()
_sensor_flow_counts = Counter()
_started_at = time.time()


def _clean(value, max_len=512):
    if value is None:
        return None
    text = str(value)
    return text[:max_len]


def _event_key(event):
    return (
        event.get("sensor_id"),
        event.get("event_id"),
        event.get("event_type"),
        event.get("source_ip"),
        event.get("destination_ip"),
        event.get("source_port"),
        event.get("destination_port"),
    )


def ingest_event(sensor_id, event):
    if not isinstance(event, dict):
        raise ValueError("event must be an object")
    item = dict(event)
    item["sensor_id"] = _clean(sensor_id, 128) or "unknown"
    item["received_at"] = time.time()
    item["event_type"] = _clean(item.get("event_type"), 128) or "UNKNOWN"
    item["severity"] = _clean(item.get("severity"), 32) or "INFO"
    item["description"] = _clean(item.get("description"), 1024) or ""
    with _lock:
        _events.append(item)
        _event_keys[_event_key(item)] += 1
        _sensor_event_counts[item["sensor_id"]] += 1
    return dict(item)


def ingest_flow(sensor_id, flow):
    if not isinstance(flow, dict):
        raise ValueError("flow must be an object")
    item = dict(flow)
    item["sensor_id"] = _clean(sensor_id, 128) or "unknown"
    item["received_at"] = time.time()
    item["flow_id"] = _clean(item.get("flow_id"), 256) or "UNKNOWN"
    with _lock:
        _flows.append(item)
        _sensor_flow_counts[item["sensor_id"]] += 1
    return dict(item)


def heartbeat(sensor_id, name="unknown", version="unknown", capabilities=None):
    return sensor_registry.heartbeat(sensor_id) or sensor_registry.register(
        sensor_id=sensor_id, name=name, version=version, capabilities=capabilities
    )


def recent_events(limit=100):
    with _lock:
        return [dict(x) for x in list(_events)[-max(1, min(int(limit), 1000)):]]


def recent_flows(limit=100):
    with _lock:
        return [dict(x) for x in list(_flows)[-max(1, min(int(limit), 1000)):]]


def overview():
    with _lock:
        by_severity = Counter(str(e.get("severity", "INFO")) for e in _events)
        by_type = Counter(str(e.get("event_type", "UNKNOWN")) for e in _events)
        by_sensor = Counter(str(e.get("sensor_id", "unknown")) for e in _events)
        recent = list(_events)[-50:]
        sensors = sensor_registry.snapshot()
        return {
            "started_at": _started_at,
            "sensors": sensors,
            "sensor_count": len(sensors),
            "online_sensors": sum(s.get("status") == "ONLINE" for s in sensors),
            "stale_sensors": sum(s.get("status") == "STALE" for s in sensors),
            "events": len(_events),
            "flows": len(_flows),
            "events_by_severity": dict(by_severity),
            "events_by_type": dict(by_type.most_common(20)),
            "events_by_sensor": dict(by_sensor),
            "recent_events": recent,
        }


def correlation_window(seconds=120, limit=100):
    cutoff = time.time() - max(1, int(seconds))
    with _lock:
        items = [e for e in _events if float(e.get("received_at", 0)) >= cutoff]
    groups = {}
    for event in items:
        key = (event.get("source_ip"), event.get("destination_ip"), event.get("event_type"), event.get("protocol"), event.get("destination_port"))
        groups.setdefault(key, []).append(event)
    result = []
    for key, group in groups.items():
        sensors = sorted({e.get("sensor_id") for e in group if e.get("sensor_id")})
        if len(sensors) < 2:
            continue
        result.append({
            "source_ip": key[0],
            "destination_ip": key[1],
            "event_type": key[2],
            "protocol": key[3],
            "destination_port": key[4],
            "sensor_count": len(sensors),
            "sensors": sensors,
            "event_count": len(group),
            "first_received": min(e.get("received_at", 0) for e in group),
            "last_received": max(e.get("received_at", 0) for e in group),
        })
    result.sort(key=lambda x: (x["sensor_count"], x["event_count"]), reverse=True)
    return result[:max(1, min(int(limit), 500))]


def reset():
    with _lock:
        _events.clear(); _flows.clear(); _event_keys.clear(); _sensor_event_counts.clear(); _sensor_flow_counts.clear()
