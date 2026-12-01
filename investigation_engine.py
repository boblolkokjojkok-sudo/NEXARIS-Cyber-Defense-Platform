"""Read-only investigation engine for defensive network analysis.

Builds an evidence-backed case view from data already observed by the analyzer.
It never invents packets, processes, identities or verdicts.
"""
from collections import Counter
from datetime import datetime
import threading
import state
import flow_engine
import alert_manager
import incident_manager

_lock = threading.Lock()


def _match(value, expected):
    return expected is None or value == expected


def _event_dict(event):
    if hasattr(event, "__dict__"):
        return dict(event.__dict__)
    return dict(event)


def reset():
    with _lock:
        pass


def get_incident(incident_id):
    for item in incident_manager.snapshot():
        if item.get("incident_id") == incident_id:
            return item
    return None


def _alerts_for_incident(incident):
    ids = set(incident.get("alert_ids") or [])
    return [a for a in alert_manager.snapshot() if a.get("alert_id") in ids]


def _events_for_alerts(alerts):
    event_ids = {
        event_id
        for alert in alerts
        for event_id in (
            list(alert.get("related_event_ids") or [])
            + ([alert.get("related_event_id")] if alert.get("related_event_id") else [])
        )
    }
    fingerprints = {
        (a.get("event_type"), a.get("source_ip"), a.get("destination_ip"), a.get("source_port"), a.get("destination_port"))
        for a in alerts
    }
    with state.security_lock:
        events = list(state.security_events)
    result = []
    for event in events:
        fp = (event.event_type, event.source_ip, event.destination_ip, event.source_port, event.destination_port)
        if getattr(event, "event_id", None) in event_ids or (not event_ids and fp in fingerprints):
            result.append(_event_dict(event))
    return result


def _flows_for_context(events, alerts):
    ips = set()
    ports = set()
    for item in events:
        if item.get("source_ip"): ips.add(item["source_ip"])
        if item.get("destination_ip"): ips.add(item["destination_ip"])
        if item.get("source_port") is not None: ports.add(int(item["source_port"]))
        if item.get("destination_port") is not None: ports.add(int(item["destination_port"]))
    for item in alerts:
        if item.get("source_ip"): ips.add(item["source_ip"])
        if item.get("destination_ip"): ips.add(item["destination_ip"])
    rows = []
    for flow in flow_engine.snapshot(limit=5000):
        if ips.intersection({flow.get("src_ip"), flow.get("dst_ip")}) or ports.intersection({flow.get("src_port"), flow.get("dst_port")}):
            rows.append(flow)
    return rows[:500]


def build_incident(incident_id):
    incident = get_incident(incident_id)
    if not incident:
        return None
    alerts = _alerts_for_incident(incident)
    events = _events_for_alerts(alerts)
    flows = _flows_for_context(events, alerts)
    return {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "incident": incident,
        "alerts": alerts,
        "events": events,
        "flows": flows,
        "summary": summarize_incident(incident, alerts, events, flows),
    }


def summarize_incident(incident, alerts, events, flows):
    sources = Counter(x.get("source_ip") for x in events if x.get("source_ip"))
    destinations = Counter(x.get("destination_ip") for x in events if x.get("destination_ip"))
    return {
        "status": incident.get("status"),
        "severity": incident.get("severity"),
        "risk_score": incident.get("risk_score", 0),
        "risk_label": incident.get("risk_label", "INFO"),
        "alert_count": len(alerts),
        "event_count": len(events),
        "flow_count": len(flows),
        "top_sources": sources.most_common(10),
        "top_destinations": destinations.most_common(10),
        "event_types": sorted({x.get("event_type") for x in events if x.get("event_type")}),
    }


def list_incidents(status=None, risk_label=None, limit=100):
    rows = incident_manager.snapshot()
    rows = [x for x in rows if _match(x.get("status"), status) and _match(x.get("risk_label"), risk_label)]
    return rows[:max(0, int(limit))]


def search(query=None, source_ip=None, destination_ip=None, protocol=None, port=None, severity=None, limit=100):
    """Search observed events/alerts/flows; all filters are exact/metadata based."""
    q = str(query).lower() if query else None
    with state.security_lock:
        events = list(state.security_events)
    out = []
    for e in reversed(events):
        d = _event_dict(e)
        text = " ".join(str(d.get(k, "")) for k in ("event_type", "severity", "description", "source_ip", "destination_ip"))
        if q and q not in text.lower(): continue
        if source_ip and d.get("source_ip") != source_ip: continue
        if destination_ip and d.get("destination_ip") != destination_ip: continue
        if severity and d.get("severity") != severity: continue
        if port and int(port) not in (d.get("source_port") or 0, d.get("destination_port") or 0): continue
        out.append({"kind": "security_event", **d})
        if len(out) >= limit: return out
    for f in flow_engine.snapshot(limit=5000):
        if protocol and f.get("protocol") != str(protocol).upper(): continue
        if source_ip and f.get("src_ip") != source_ip: continue
        if destination_ip and f.get("dst_ip") != destination_ip: continue
        if port and int(port) not in (f.get("src_port") or 0, f.get("dst_port") or 0): continue
        if q and q not in str(f).lower(): continue
        out.append({"kind": "flow", **f})
        if len(out) >= limit: break
    return out
