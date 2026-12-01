"""Compare observed sessions using metadata only."""
from collections import Counter
import flow_engine
import state
import database


def _current_summary():
    flows = flow_engine.snapshot(limit=5000)
    protocols = Counter(f.get("protocol", "UNKNOWN") for f in flows)
    ports = Counter()
    peers = Counter()
    for f in flows:
        for p in (f.get("src_port"), f.get("dst_port")):
            if p:
                ports[int(p)] += 1
        for ip in (f.get("src_ip"), f.get("dst_ip")):
            if ip:
                peers[ip] += 1
    return {"session_id": state.session_id, "flows": len(flows), "packets": state.packet_count, "bytes": state.total_bytes, "protocols": dict(protocols), "ports": dict(ports), "peers": dict(peers)}


def compare_current(previous_session_id=None):
    current = _current_summary()
    if previous_session_id:
        previous = database.get_session(previous_session_id)
    else:
        rows = database.history(50)
        previous = next((r for r in rows if r.get("session_id") != state.session_id), None)
    if not previous:
        return {"available": False, "reason": "NO_COMPARABLE_SESSION", "current": current}
    return compare_summaries(current, previous)


def compare_summaries(current, previous):
    def as_dict(value):
        return dict(value or {}) if isinstance(value, dict) else {}
    cp, pp = as_dict(current.get("protocols")), as_dict(previous.get("protocols"))
    current_keys, previous_keys = set(cp), set(pp)
    return {
        "available": True,
        "current_session": current.get("session_id"),
        "previous_session": previous.get("session_id"),
        "packet_delta": int(current.get("packets", 0)) - int(previous.get("packet_count", previous.get("packets", 0)) or 0),
        "byte_delta": int(current.get("bytes", 0)) - int(previous.get("total_bytes", previous.get("bytes", 0)) or 0),
        "new_protocols": sorted(current_keys - previous_keys),
        "missing_protocols": sorted(previous_keys - current_keys),
        "protocol_changes": {k: {"current": cp.get(k, 0), "previous": pp.get(k, 0)} for k in sorted(current_keys | previous_keys) if cp.get(k, 0) != pp.get(k, 0)},
    }
