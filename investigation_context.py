"""NEXARIS Investigation Core 1.0.

Read-only correlation service for desktop investigation workflows.
It links observed flows, packets, security events, alerts and incidents without
performing any network action.
"""
from __future__ import annotations

from datetime import datetime, timezone

import alert_manager
import event_intelligence
import flow_engine
import incident_manager
import packet_store
import state


def _ts(value):
    if value is None or value == "":
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    try:
        return datetime.strptime(text, "%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        pass
    try:
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc).timestamp()
        return parsed.timestamp()
    except (TypeError, ValueError, OverflowError):
        return 0.0


def _dict_event(event):
    return event.__dict__.copy() if hasattr(event, "__dict__") else dict(event)


def _endpoint_match(item, src_ip=None, src_port=None, dst_ip=None, dst_port=None, protocol=None):
    if protocol and str(item.get("protocol", "")).upper() != str(protocol).upper():
        return False
    checks = (("src_ip", src_ip), ("src_port", src_port), ("dst_ip", dst_ip), ("dst_port", dst_port))
    for key, expected in checks:
        if expected in (None, ""):
            continue
        if str(item.get(key)) != str(expected):
            return False
    return True


def _flow_matches(flow, *, flow_id=None, src_ip=None, src_port=None, dst_ip=None, dst_port=None, protocol=None):
    if flow_id and str(flow.get("flow_id")) == str(flow_id):
        return True
    direct = _endpoint_match(flow, src_ip, src_port, dst_ip, dst_port, protocol)
    reverse = _endpoint_match(
        flow,
        dst_ip, dst_port, src_ip, src_port, protocol,
    )
    return direct or reverse


def _packet_matches(packet, *, flow_id=None, flow_key=None, src_ip=None, src_port=None, dst_ip=None, dst_port=None, protocol=None):
    if flow_id and str(packet.get("flow_id")) == str(flow_id):
        return True
    if flow_key and str(packet.get("flow_key")) == str(flow_key):
        return True
    return _endpoint_match(packet, src_ip, src_port, dst_ip, dst_port, protocol) or _endpoint_match(
        packet, dst_ip, dst_port, src_ip, src_port, protocol
    )


def _event_matches(event, *, src_ip=None, dst_ip=None, src_port=None, dst_port=None, event_id=None):
    if event_id and str(event.get("event_id")) == str(event_id):
        return True
    # Events may be intentionally less specific than a flow. Endpoint matching
    # therefore uses IPs as the primary correlation and ports only when present.
    es, ed = event.get("source_ip"), event.get("destination_ip")
    if src_ip and dst_ip:
        if not ((str(es) == str(src_ip) and str(ed) == str(dst_ip)) or (str(es) == str(dst_ip) and str(ed) == str(src_ip))):
            return False
    elif src_ip and str(es) != str(src_ip) and str(ed) != str(src_ip):
        return False
    elif dst_ip and str(es) != str(dst_ip) and str(ed) != str(dst_ip):
        return False
    if src_port not in (None, "") and event.get("source_port") not in (None, "") and str(event.get("source_port")) not in {str(src_port), str(dst_port)}:
        return False
    if dst_port not in (None, "") and event.get("destination_port") not in (None, "") and str(event.get("destination_port")) not in {str(dst_port), str(src_port)}:
        return False
    return bool(event_id or src_ip or dst_ip)


def _alert_matches(alert, **kwargs):
    return _event_matches(alert, **kwargs)


def _incident_matches(incident, alerts):
    ids = set(incident.get("alert_ids") or [])
    return bool(ids.intersection({a.get("alert_id") for a in alerts}))


def context(*, flow_id=None, flow_key=None, src_ip=None, src_port=None, dst_ip=None, dst_port=None,
            protocol=None, event_id=None, alert_id=None, incident_id=None, limit=200):
    """Return a bounded, read-only investigation context."""
    limit = max(10, min(int(limit), 500))
    flows = flow_engine.snapshot(limit=1000)

    if incident_id:
        incidents = incident_manager.snapshot()
        selected_incident = next((x for x in incidents if str(x.get("incident_id")) == str(incident_id)), None)
        if selected_incident:
            alert_ids = set(selected_incident.get("alert_ids") or [])
            alerts = [a for a in alert_manager.snapshot() if a.get("alert_id") in alert_ids]
            related_event_ids = {
                event_id
                for alert in alerts
                for event_id in (
                    list(alert.get("related_event_ids") or [])
                    + ([alert.get("related_event_id")] if alert.get("related_event_id") else [])
                )
            }
            events = [
                event for event in event_intelligence.snapshot(500).get("events", [])
                if event.get("event_id") in related_event_ids
            ]
            if alerts:
                first = alerts[0]
                src_ip = src_ip or first.get("source_ip")
                dst_ip = dst_ip or first.get("destination_ip")
                src_port = src_port or first.get("source_port")
                dst_port = dst_port or first.get("destination_port")
            matched_flows = [f for f in flows if _flow_matches(f, src_ip=src_ip, src_port=src_port, dst_ip=dst_ip, dst_port=dst_port, protocol=protocol)]
        else:
            selected_incident = None
            alerts, events, matched_flows = [], [], []
    else:
        selected_incident = None
        alerts_all = alert_manager.snapshot()
        alerts = [a for a in alerts_all if (not alert_id or str(a.get("alert_id")) == str(alert_id)) and _alert_matches(a, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port, event_id=event_id)]
        if alert_id and alerts:
            a = alerts[0]
            src_ip = src_ip or a.get("source_ip")
            dst_ip = dst_ip or a.get("destination_ip")
            src_port = src_port or a.get("source_port")
            dst_port = dst_port or a.get("destination_port")
        has_scope = any([flow_id, event_id, alert_id, src_ip, dst_ip, src_port, dst_port, protocol])
        matched_flows = [f for f in flows if _flow_matches(f, flow_id=flow_id, src_ip=src_ip, src_port=src_port, dst_ip=dst_ip, dst_port=dst_port, protocol=protocol)] if has_scope else flows[:limit]
        event_rows = event_intelligence.snapshot(500).get("events", [])
        events = [e for e in event_rows if _event_matches(e, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port, event_id=event_id)] if has_scope else event_rows[:limit]
        if not has_scope:
            alerts = alerts_all[:limit]

    if flow_id and matched_flows:
        selected_flow = next((f for f in matched_flows if str(f.get("flow_id")) == str(flow_id)), matched_flows[0])
        src_ip = selected_flow.get("src_ip")
        dst_ip = selected_flow.get("dst_ip")
        src_port = selected_flow.get("src_port")
        dst_port = selected_flow.get("dst_port")
        protocol = selected_flow.get("protocol")
        flow_key = selected_flow.get("key")
    else:
        selected_flow = matched_flows[0] if len(matched_flows) == 1 else None

    packets = packet_store.list_packets(
        limit=limit,
        ip=src_ip if src_ip and dst_ip is None else None,
        protocol=protocol,
    ) if (src_ip or protocol) else packet_store.list_packets(limit=limit)
    if src_ip and dst_ip:
        packets = [p for p in packet_store.list_packets(limit=1000, protocol=protocol) if _packet_matches(
            p, flow_id=flow_id, flow_key=flow_key, src_ip=src_ip, src_port=src_port, dst_ip=dst_ip, dst_port=dst_port, protocol=protocol
        )][:limit]

    if not incident_id:
        incidents = incident_manager.snapshot()
        incident_rows = [i for i in incidents if _incident_matches(i, alerts)] if alerts else []
    else:
        incident_rows = [selected_incident] if selected_incident else []

    timeline = []
    for row in events:
        timeline.append({"kind": "event", "timestamp": row.get("timestamp", row.get("created_at")), "severity": row.get("severity", "INFO"), "title": row.get("event_type", "Security Event"), "entity": f"{row.get('source_ip') or '—'} → {row.get('destination_ip') or '—'}", "id": row.get("event_id")})
    for row in alerts:
        timeline.append({"kind": "alert", "timestamp": row.get("updated_at", row.get("created_at")), "severity": row.get("severity", "INFO"), "title": row.get("event_type", "Alert"), "entity": f"{row.get('source_ip') or '—'} → {row.get('destination_ip') or '—'}", "id": row.get("alert_id")})
    for row in packets[:limit]:
        timeline.append({"kind": "packet", "timestamp": row.get("epoch", row.get("timestamp")), "severity": "INFO", "title": f"Packet #{row.get('packet_id')}", "entity": f"{row.get('src_ip') or '—'}:{row.get('src_port') or '—'} → {row.get('dst_ip') or '—'}:{row.get('dst_port') or '—'}", "id": row.get("packet_id")})
    timeline.sort(key=lambda x: _ts(x.get("timestamp")), reverse=True)

    return {
        "selection": {
            "flow_id": selected_flow.get("flow_id") if selected_flow else flow_id,
            "flow_key": str(flow_key) if flow_key is not None else None,
            "source": {"ip": src_ip, "port": src_port},
            "destination": {"ip": dst_ip, "port": dst_port},
            "protocol": protocol,
        },
        "flow": selected_flow,
        "flows": matched_flows[:limit],
        "packets": packets[:limit],
        "events": events[:limit],
        "alerts": alerts[:limit],
        "incidents": incident_rows[:limit],
        "timeline": timeline[:limit],
        "counts": {"flows": len(matched_flows), "packets": len(packets), "events": len(events), "alerts": len(alerts), "incidents": len(incident_rows)},
    }
