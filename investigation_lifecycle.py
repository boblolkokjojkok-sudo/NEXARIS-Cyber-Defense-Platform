"""Deterministic Investigation Lifecycle projection for NEXARIS.

This module does not invent telemetry or security verdicts. It resolves the
existing object references between Security Event, Detection, Alert, Incident,
Case and Evidence and exposes a stable read-only lifecycle contract.
"""
from __future__ import annotations

from typing import Any, Iterable


OBJECT_ORDER = ("event", "detection", "alert", "incident", "case", "evidence")
ID_FIELDS = {
    "event": "event_id",
    "detection": "detection_id",
    "alert": "alert_id",
    "incident": "incident_id",
    "case": "case_id",
    "evidence": "evidence_id",
}


def _index(rows: Iterable[dict[str, Any]], field: str) -> dict[str, dict[str, Any]]:
    return {
        str(row.get(field)): row
        for row in rows
        if isinstance(row, dict) and row.get(field) not in (None, "")
    }


def _event_alert_ids(event_id: str, alerts: dict[str, dict[str, Any]]) -> list[str]:
    out = []
    for alert_id, alert in alerts.items():
        ids = [str(x) for x in (alert.get("related_event_ids") or []) if x not in (None, "")]
        if alert.get("related_event_id") not in (None, ""):
            ids.append(str(alert["related_event_id"]))
        if event_id in ids:
            out.append(alert_id)
    return sorted(set(out))


def _incident_alert_ids(incident: dict[str, Any]) -> list[str]:
    return sorted({str(x) for x in (incident.get("alert_ids") or []) if x not in (None, "")})


def _case_evidence(case: dict[str, Any]) -> list[dict[str, Any]]:
    return [x for x in (case.get("evidence") or []) if isinstance(x, dict)]


def _canonical(object_type: str, object_id: Any) -> str:
    return f"{object_type}:{object_id}"


def _node(object_type: str, row: dict[str, Any]) -> dict[str, Any]:
    field = ID_FIELDS[object_type]
    object_id = str(row[field])
    return {
        "object_type": object_type,
        "object_id": object_id,
        "canonical_id": _canonical(object_type, object_id),
        "severity": row.get("severity") or row.get("priority") or "INFO",
        "timestamp": row.get("timestamp") or row.get("created_at") or row.get("updated_at"),
        "source": {
            "event": "SECURITY_EVENTS",
            "detection": "DETECTION_ENGINE",
            "alert": "ALERT_MANAGER",
            "incident": "INCIDENT_MANAGER",
            "case": "CASE_MANAGER",
            "evidence": "CASE_EVIDENCE",
        }[object_type],
    }


def _find_chain(
    *,
    object_type: str,
    object_id: str,
    events: dict[str, dict[str, Any]],
    detections: dict[str, dict[str, Any]],
    alerts: dict[str, dict[str, Any]],
    incidents: dict[str, dict[str, Any]],
    cases: dict[str, dict[str, Any]],
    evidence: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    selected: dict[str, dict[str, Any]] = {}
    warnings: list[dict[str, Any]] = []

    def add(kind: str, row: dict[str, Any] | None, relation: str | None = None) -> None:
        if not row:
            if relation:
                warnings.append({"code": f"MISSING_{kind.upper()}", "message": f"{kind.title()} is not available", "relation": relation})
            return
        selected[_canonical(kind, row[ID_FIELDS[kind]])] = _node(kind, row)

    if object_type not in ID_FIELDS:
        raise ValueError(f"unsupported object type: {object_type}")
    if not object_id:
        raise ValueError("object_id is required")

    # Resolve outward from the requested object.
    event = events.get(object_id) if object_type == "event" else None
    detection = detections.get(object_id) if object_type == "detection" else None
    alert = alerts.get(object_id) if object_type == "alert" else None
    incident = incidents.get(object_id) if object_type == "incident" else None
    case = cases.get(object_id) if object_type == "case" else None
    evd = evidence.get(object_id) if object_type == "evidence" else None

    if evd:
        case = cases.get(str(evd.get("case_id") or ""))
        if not case:
            warnings.append({"code": "MISSING_CASE", "message": f"Evidence {object_id} has no available case", "relation": "EVIDENCE_CASE"})
    if case:
        incident = incidents.get(str(case.get("incident_id") or ""))
        if not incident and case.get("incident_id"):
            warnings.append({"code": "MISSING_INCIDENT", "message": f"Case {object_id} references unavailable incident {case['incident_id']}", "relation": "INCIDENT_CASE"})
    if incident:
        alert_ids = _incident_alert_ids(incident)
        alert = alerts.get(alert_ids[0]) if alert_ids else None
        if not alert and alert_ids:
            warnings.append({"code": "MISSING_ALERT", "message": f"Incident {incident[ID_FIELDS['incident']]} has no available linked alert", "relation": "ALERT_INCIDENT"})
    if alert:
        related = [str(x) for x in (alert.get("related_event_ids") or []) if x not in (None, "")]
        if alert.get("related_event_id") not in (None, ""):
            related.insert(0, str(alert["related_event_id"]))
        event = events.get(related[0]) if related else None
        if not event and related:
            warnings.append({"code": "MISSING_EVENT", "message": "Alert references an unavailable security event", "relation": "EVENT_ALERT"})
    if detection:
        event = events.get(str(detection.get("event_id") or "")) or event
        if not event and detection.get("event_id"):
            warnings.append({"code": "MISSING_EVENT", "message": f"Detection {object_id} references unavailable event {detection['event_id']}", "relation": "EVENT_DETECTION"})
    if event:
        detection = detections.get(str(event.get("detection_id") or "")) or detection
        if not detection and event.get("detection_id"):
            warnings.append({"code": "MISSING_DETECTION", "message": f"Event {object_id} references unavailable detection {event['detection_id']}", "relation": "EVENT_DETECTION"})
        if not alert:
            ids = _event_alert_ids(str(event[ID_FIELDS["event"]]), alerts)
            alert = alerts.get(ids[0]) if ids else None
        if alert and not incident:
            incident = next((x for x in incidents.values() if str(alert[ID_FIELDS["alert"]]) in _incident_alert_ids(x)), None)
        if incident and not case:
            case = next((x for x in cases.values() if str(x.get("incident_id") or "") == str(incident[ID_FIELDS["incident"]])), None)

    # Expand the lifecycle to every exact object explicitly referenced by the
    # resolved incident/case. This avoids silently dropping sibling alerts or
    # evidence when the starting point is an incident or case.
    if incident:
        for linked_alert_id in _incident_alert_ids(incident):
            linked_alert = alerts.get(linked_alert_id)
            if linked_alert:
                add("alert", linked_alert)
                linked_event_ids = [
                    str(x) for x in (linked_alert.get("related_event_ids") or [])
                    if x not in (None, "")
                ]
                if linked_alert.get("related_event_id") not in (None, ""):
                    linked_event_ids.insert(0, str(linked_alert["related_event_id"]))
                for linked_event_id in sorted(set(linked_event_ids)):
                    linked_event = events.get(linked_event_id)
                    if linked_event:
                        add("event", linked_event)
                        linked_detection_id = str(linked_event.get("detection_id") or "")
                        if linked_detection_id and linked_detection_id in detections:
                            add("detection", detections[linked_detection_id])
    add("event", event)
    add("detection", detection)
    add("alert", alert)
    add("incident", incident)
    add("case", case)

    if case:
        for item in _case_evidence(case):
            item_id = str(item.get("evidence_id") or "")
            if item_id:
                evidence[item_id] = item
                add("evidence", item)
    elif evd:
        add("evidence", evd)

    # Exact relations only.
    relations = []
    def rel(a: str, b: str, relation: str) -> None:
        if a in selected and b in selected:
            relations.append({"source": a, "target": b, "relation": relation})

    event_id = _canonical("event", event[ID_FIELDS["event"]]) if event else None
    detection_id = _canonical("detection", detection[ID_FIELDS["detection"]]) if detection else None
    alert_id = _canonical("alert", alert[ID_FIELDS["alert"]]) if alert else None
    incident_id = _canonical("incident", incident[ID_FIELDS["incident"]]) if incident else None
    case_id = _canonical("case", case[ID_FIELDS["case"]]) if case else None

    if event_id and detection_id: rel(event_id, detection_id, "EVENT_DETECTION")
    if event_id and alert_id: rel(event_id, alert_id, "EVENT_ALERT")
    if alert_id and incident_id: rel(alert_id, incident_id, "ALERT_INCIDENT")
    if incident_id and case_id: rel(incident_id, case_id, "INCIDENT_CASE")
    if case_id:
        for key in sorted(k for k in selected if k.startswith("evidence:")):
            rel(case_id, key, "CASE_EVIDENCE")

    # Add exact sibling relationships from the selected incident.
    if incident:
        inc_key = _canonical("incident", incident[ID_FIELDS["incident"]])
        for key in sorted(k for k in selected if k.startswith("alert:")):
            alert_row = alerts.get(key.split(":", 1)[1])
            if alert_row:
                rel(key, inc_key, "ALERT_INCIDENT")
                event_ids = [str(x) for x in (alert_row.get("related_event_ids") or []) if x not in (None, "")]
                if alert_row.get("related_event_id") not in (None, ""):
                    event_ids.append(str(alert_row["related_event_id"]))
                for event_id_value in sorted(set(event_ids)):
                    event_key = _canonical("event", event_id_value)
                    rel(event_key, key, "EVENT_ALERT")
                    event_row = events.get(event_id_value)
                    if event_row:
                        detection_id_value = str(event_row.get("detection_id") or "")
                        if detection_id_value:
                            rel(event_key, _canonical("detection", detection_id_value), "EVENT_DETECTION")

    order = {kind: i for i, kind in enumerate(OBJECT_ORDER)}
    chain = sorted(selected.values(), key=lambda x: (order[x["object_type"]], x["object_id"]))

    expected = ["event", "detection", "alert", "incident", "case"]
    missing = [kind for kind in expected if not any(x["object_type"] == kind for x in chain)]
    if missing:
        for kind in missing:
            warnings.append({"code": f"MISSING_{kind.upper()}", "message": f"{kind.title()} is not available in the lifecycle"})
    completeness = "COMPLETE" if not missing and not warnings else "PARTIAL" if chain else "UNAVAILABLE"

    return {
        "schema_version": 1,
        "requested": {"object_type": object_type, "object_id": object_id, "canonical_id": _canonical(object_type, object_id)},
        "completeness": completeness,
        "chain": chain,
        "relations": sorted(relations, key=lambda x: (x["source"], x["target"], x["relation"])),
        "warnings": _unique_warnings(warnings),
        "navigation": {
            "graph": {"focus_id": next((x["canonical_id"] for x in chain if x["object_type"] == object_type), None)},
            "timeline": {"focus_id": next((x["canonical_id"] for x in chain if x["object_type"] == object_type), None)},
            "explanation": {
                "event_id": event.get("event_id") if event else None,
                "detection_id": detection.get("detection_id") if detection else None,
                "alert_id": alert.get("alert_id") if alert else None,
                "incident_id": incident.get("incident_id") if incident else None,
            },
        },
    }


def _unique_warnings(warnings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    unique = {}
    for warning in warnings:
        item = json_key(warning)
        key = (item["code"], item.get("relation") or "", item["message"])
        unique[key] = item
    return [unique[key] for key in sorted(unique)]


def json_key(value: dict[str, Any]) -> dict[str, Any]:
    # Stable, JSON-compatible copy used for deterministic warning de-duplication.
    return {
        "code": str(value.get("code") or ""),
        "message": str(value.get("message") or ""),
        "relation": value.get("relation"),
    }


def build_lifecycle(
    *,
    object_type: str,
    object_id: str,
    events: Iterable[dict[str, Any]],
    detections: Iterable[dict[str, Any]],
    alerts: Iterable[dict[str, Any]],
    incidents: Iterable[dict[str, Any]],
    cases: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    evidence_rows = [
        item
        for case in cases
        if isinstance(case, dict)
        for item in (case.get("evidence") or [])
        if isinstance(item, dict)
    ]
    return _find_chain(
        object_type=str(object_type or "").lower(),
        object_id=str(object_id or ""),
        events=_index(events, "event_id"),
        detections=_index(detections, "detection_id"),
        alerts=_index(alerts, "alert_id"),
        incidents=_index(incidents, "incident_id"),
        cases=_index(cases, "case_id"),
        evidence=_index(evidence_rows, "evidence_id"),
    )


def snapshot(*, object_type: str, object_id: str) -> dict[str, Any]:
    import alert_manager
    import case_manager
    import incident_manager
    import state
    from security import detection_pipeline

    with state.security_lock:
        events = [
            {
                **getattr(event, "__dict__", {}),
            }
            for event in state.security_events
        ]
    detections = detection_pipeline.snapshot(5000).get("history", [])
    return build_lifecycle(
        object_type=object_type,
        object_id=object_id,
        events=events,
        detections=detections,
        alerts=alert_manager.snapshot(),
        incidents=incident_manager.snapshot(),
        cases=case_manager.snapshot(),
    )
