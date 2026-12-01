"""Read-only packet/flow/event investigation facade.

Raw packet payloads are intentionally not retained here. If a PCAP was saved,
its path is exposed as evidence rather than copied into memory.
"""
import state
import flow_engine
import investigation_engine


def flows(protocol=None, ip=None, port=None, limit=100):
    rows = flow_engine.snapshot(limit=5000)
    out = []
    for f in rows:
        if protocol and f.get("protocol") != str(protocol).upper(): continue
        if ip and ip not in (f.get("src_ip"), f.get("dst_ip")): continue
        if port and int(port) not in (f.get("src_port") or 0, f.get("dst_port") or 0): continue
        out.append(f)
        if len(out) >= int(limit): break
    return out


def events(severity=None, event_type=None, limit=100):
    with state.security_lock:
        rows = list(state.security_events)
    out = [e for e in rows if (not severity or e.severity == severity) and (not event_type or e.event_type == event_type)]
    return [e.__dict__.copy() if hasattr(e, "__dict__") else e for e in out[-int(limit):][::-1]]


def search(query=None, **filters):
    return investigation_engine.search(query=query, **filters)


def incident(incident_id):
    return investigation_engine.build_incident(incident_id)


def source_info():
    return {"pcap_path": state.pcap_path, "replay_path": state.replay_path, "payload_storage": False}
