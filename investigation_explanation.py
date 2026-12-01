"""Deterministic read-only explanations for existing NEXARIS detections."""
from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import logging
from typing import Any, Mapping

import investigation_graph
import mitre_attack
from core import evidence as evidence_contract


LOGGER = logging.getLogger(__name__)
SUPPORTED_OBJECT_TYPES = ("event", "detection", "alert", "incident")
SUPPORTED_DETECTION_CATEGORIES = ("rule", "anomaly", "indicator", "context")
MAX_EVIDENCE = 50
MAX_TIMELINE = 50


@dataclass(frozen=True, slots=True)
class ExplanationWarning:
    code: str
    message: str
    object_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "object_id": self.object_id}


@dataclass(slots=True)
class DetectionExplanation:
    object: dict[str, Any]
    detection: dict[str, Any] | None
    explanation: dict[str, Any]
    matched_conditions: list[dict[str, Any]] = field(default_factory=list)
    observed_values: dict[str, Any] = field(default_factory=dict)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    context: dict[str, Any] = field(default_factory=dict)
    risk: dict[str, Any] | None = None
    severity_chain: list[dict[str, Any]] = field(default_factory=list)
    security_chain: list[dict[str, Any]] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[ExplanationWarning] = field(default_factory=list)
    attack_mapping: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "object": self.object,
            "detection": self.detection,
            "explanation": self.explanation,
            "matched_conditions": self.matched_conditions,
            "observed_values": self.observed_values,
            "evidence": self.evidence,
            "context": self.context,
            "risk": self.risk,
            "severity_chain": self.severity_chain,
            "security_chain": self.security_chain,
            "timeline": self.timeline,
            "attack_mapping": self.attack_mapping,
            "warnings": [warning.to_dict() for warning in self.warnings],
        }


def _index(rows: list[dict[str, Any]], field: str) -> dict[str, dict[str, Any]]:
    return {str(row[field]): row for row in rows if row.get(field) not in (None, "")}


def _reference(object_type: str, object_id: Any, label: Any = None) -> dict[str, str]:
    return {
        "type": object_type,
        "id": f"{object_type}:{object_id}",
        "label": str(label or object_id),
    }


def _safe_values(*rows: Mapping[str, Any] | None) -> dict[str, Any]:
    allowed = (
        "src_ip", "dst_ip", "source_ip", "destination_ip", "src_port",
        "dst_port", "source_port", "destination_port", "protocol", "packets",
        "bytes", "duration", "packet_rate", "byte_rate", "retransmissions",
        "duplicate_acks", "new_flow", "external", "flow_id", "process_id",
        "process_name", "pid", "application", "sni", "tls_version", "dns_name",
    )
    output: dict[str, Any] = {}
    for row in rows:
        if not row:
            continue
        for key in allowed:
            value = row.get(key)
            if value not in (None, ""):
                output.setdefault(key, value)
    return output


def _parse_evidence(items: list[Any]) -> dict[str, Any]:
    result = {}
    for item in items:
        text = str(item)
        if "=" not in text:
            continue
        key, value = text.split("=", 1)
        if key and key not in {"raw_hex", "payload", "password", "token", "cookie"}:
            result.setdefault(key, value)
    return result


def _first(rows: list[dict[str, Any]], identifiers: list[Any], field: str) -> dict[str, Any] | None:
    wanted = {str(value) for value in identifiers if value not in (None, "")}
    return next((row for row in rows if str(row.get(field)) in wanted), None)


def explain_sources(
    sources: investigation_graph.GraphSources,
    *,
    object_type: str,
    object_id: Any,
) -> dict[str, Any]:
    """Resolve one existing object into a bounded, reproducible explanation."""
    object_type = str(object_type or "").lower()
    object_id = str(object_id or "")
    if object_type not in SUPPORTED_OBJECT_TYPES:
        raise ValueError(f"unsupported explanation object type: {object_type}")
    if not object_id:
        raise ValueError("object ID is required")

    events = _index(sources.events, "event_id")
    detections = _index(sources.detections, "detection_id")
    alerts = _index(sources.alerts, "alert_id")
    incidents = _index(sources.incidents, "incident_id")
    warnings: list[ExplanationWarning] = []
    target = {
        "event": events, "detection": detections,
        "alert": alerts, "incident": incidents,
    }[object_type].get(object_id)
    canonical_id = f"{object_type}:{object_id}"
    if target is None:
        warnings.extend([
            ExplanationWarning(f"MISSING_{object_type.upper()}", f"{object_type.title()} {object_id} was not found", canonical_id),
            ExplanationWarning("STALE_OBJECT", "Current live context is unavailable", canonical_id),
        ])

    event = target if object_type == "event" else None
    detection = target if object_type == "detection" else None
    alert = target if object_type == "alert" else None
    incident = target if object_type == "incident" else None

    if incident:
        alert = _first(sources.alerts, list(incident.get("alert_ids") or []), "alert_id")
        if alert is None:
            warnings.append(ExplanationWarning("MISSING_ALERT", "Incident has no available alert", canonical_id))
    if alert:
        event_ids = list(alert.get("related_event_ids") or [])
        if alert.get("related_event_id"):
            event_ids.insert(0, alert["related_event_id"])
        event = _first(sources.events, event_ids, "event_id")
        if event is None:
            warnings.append(ExplanationWarning("MISSING_EVENT", "Related event is outside the current retention window", canonical_id))
    if detection and not event:
        event = events.get(str(detection.get("event_id") or ""))
    if event and not detection:
        detection = detections.get(str(event.get("detection_id") or ""))
    if event and not alert:
        alert = next((
            row for row in sources.alerts
            if str(event.get("event_id")) in {
                str(value) for value in list(row.get("related_event_ids") or [])
                + ([row.get("related_event_id")] if row.get("related_event_id") else [])
            }
        ), None)
    if alert and not incident:
        incident = next((row for row in sources.incidents if alert.get("alert_id") in (row.get("alert_ids") or [])), None)
    cases = [row for row in sources.cases if incident and str(row.get("incident_id")) == str(incident.get("incident_id"))]

    if detection is None:
        warnings.append(ExplanationWarning("MISSING_DETECTION", "Detection record is not available in bounded history", canonical_id))
    if event is None and not any(w.code == "MISSING_EVENT" for w in warnings):
        warnings.append(ExplanationWarning("MISSING_EVENT", "Security event is not available", canonical_id))

    flow_id = (detection or {}).get("flow_id") or (event or {}).get("flow_id")
    flow = next((row for row in sources.flows if str(row.get("flow_id")) == str(flow_id)), None) if flow_id else None
    if flow_id and flow is None:
        warnings.append(ExplanationWarning("MISSING_FLOW", f"Flow {flow_id} is unavailable", canonical_id))
    elif not flow_id:
        warnings.append(ExplanationWarning("MISSING_FLOW", "No flow reference was recorded", canonical_id))

    hosts = [
        row for row in sources.hosts
        if flow and row.get("ip") in {flow.get("src_ip"), flow.get("dst_ip")}
    ]
    if flow and not hosts:
        warnings.append(ExplanationWarning("MISSING_HOST", "Related hosts are unavailable", canonical_id))
    process_id = (flow or {}).get("process_id") or (detection or {}).get("process_id")
    process = next((row for row in sources.processes if str(row.get("process_id")) == str(process_id)), None) if process_id else None
    if process_id and process is None:
        warnings.append(ExplanationWarning("MISSING_PROCESS", f"Process {process_id} is unavailable", canonical_id))

    conditions = list((detection or {}).get("matched_conditions") or [])
    if not conditions:
        warnings.append(ExplanationWarning("MISSING_MATCHED_CONDITIONS", "The originating detector did not record structured conditions", canonical_id))
    rule_id = (detection or {}).get("rule_id") or (event or {}).get("rule_id")
    if not rule_id:
        warnings.append(ExplanationWarning("MISSING_RULE", "No rule ID was recorded", canonical_id))
    category = str((detection or {}).get("category") or "").lower()
    if detection and category and category not in SUPPORTED_DETECTION_CATEGORIES:
        warnings.append(ExplanationWarning("UNSUPPORTED_DETECTION_TYPE", f"Unsupported detection category: {category}", canonical_id))

    evidence: list[dict[str, Any]] = []
    if flow:
        evidence.append(_reference("flow", flow["flow_id"], f"{flow.get('src_ip')} → {flow.get('dst_ip')}"))
    for host in hosts:
        evidence.append(_reference("host", host["host_id"], host.get("ip")))
    if process:
        evidence.append(_reference("process", process["process_id"], process.get("process_name")))
    packets = [row for row in sources.packets if flow_id and str(row.get("flow_id")) == str(flow_id)][:10]
    evidence.extend(_reference("packet", row["packet_id"], f"Packet #{row['packet_id']}") for row in packets if row.get("packet_id") is not None)
    if event:
        evidence.append(_reference("event", event["event_id"], event.get("event_type")))
    if detection:
        evidence.append(_reference("detection", detection["detection_id"], rule_id or detection.get("kind")))
    if not evidence:
        warnings.append(ExplanationWarning("MISSING_EVIDENCE", "No referenced evidence object is available", canonical_id))

    observed = dict((detection or {}).get("observed_values") or {})
    observed.update({key: value for key, value in _safe_values(flow, event, detection).items() if key not in observed})
    evidence_strings = list((detection or {}).get("evidence") or (event or {}).get("evidence") or [])
    observed.update({key: value for key, value in _parse_evidence(evidence_strings).items() if key not in observed})

    risk_source = next((row for row in (event, alert, incident) if row and row.get("risk_score") is not None), None)
    risk = None
    if risk_source:
        risk = {
            "score": risk_source.get("risk_score"),
            "label": risk_source.get("risk_label"),
            "factors": list(risk_source.get("risk_factors") or []),
            "source": next(name for name, row in (("event", event), ("alert", alert), ("incident", incident)) if row is risk_source),
        }
    else:
        warnings.append(ExplanationWarning("MISSING_RISK", "Risk was not recorded for this chain", canonical_id))
    if not (detection or {}).get("confidence"):
        warnings.append(ExplanationWarning("MISSING_CONFIDENCE", "Detection confidence is not provided by the current engine", canonical_id))

    attack_mapping = mitre_attack.lookup(rule_id)
    if not attack_mapping["mapped"]:
        warnings.append(ExplanationWarning("MISSING_ATTACK_MAPPING", attack_mapping["rationale"], canonical_id))

    chain: list[dict[str, Any]] = []
    for kind, row, field, label_field in (
        ("detection", detection, "detection_id", "rule_id"),
        ("event", event, "event_id", "event_type"),
        ("alert", alert, "alert_id", "event_type"),
        ("incident", incident, "incident_id", "title"),
    ):
        if row:
            chain.append(_reference(kind, row[field], row.get(label_field)))
    chain.extend(_reference("case", row["case_id"], row.get("title")) for row in cases)

    severity_chain = [
        {"source": kind, "object_id": ref["id"], "severity": str(row.get("severity") or row.get("priority") or "INFO").upper()}
        for kind, row, ref in (
            ("detection", detection, _reference("detection", detection["detection_id"])) if detection else (None, None, None),
            ("event", event, _reference("event", event["event_id"])) if event else (None, None, None),
            ("alert", alert, _reference("alert", alert["alert_id"])) if alert else (None, None, None),
            ("incident", incident, _reference("incident", incident["incident_id"])) if incident else (None, None, None),
        )
        if row
    ]
    has_evidence = bool(evidence or evidence_strings)
    completeness = "COMPLETE" if detection and event and conditions and has_evidence else "PARTIAL" if (detection or event) and has_evidence else "LIMITED"
    if completeness != "COMPLETE":
        warnings.append(ExplanationWarning("EXPLANATION_DATA_LIMITED", f"Explanation completeness is {completeness}", canonical_id))

    title = str((detection or {}).get("description") or (event or {}).get("description") or (target or {}).get("title") or (target or {}).get("event_type") or object_id)
    if str((event or {}).get("event_type") or "").startswith("NEW_"):
        summary = f"New or previously unseen value was reported by {rule_id or 'the existing detector'}."
    elif detection:
        summary = f"{title} The existing detector recorded rule {rule_id or 'unavailable'} using the observations shown below."
    elif event:
        summary = f"{title} Detection history needed for a complete explanation is unavailable."
    else:
        summary = "Current live context for this object is unavailable."
    explanation_id = "explanation:" + sha256(f"{object_type}:{object_id}:{(detection or {}).get('detection_id','')}".encode()).hexdigest()[:20]
    timeline_rows = {
        "detection": detection, "event": event, "alert": alert, "incident": incident,
    }
    timeline = []
    for item in chain[:MAX_TIMELINE]:
        row = timeline_rows.get(item["type"])
        if item["type"] == "case":
            row = next((case for case in cases if f"case:{case['case_id']}" == item["id"]), None)
        row = row or {}
        timeline.append({
            "type": item["type"], "id": item["id"], "label": item["label"],
            "timestamp": row.get("timestamp") or row.get("created_at"),
        })
    result = DetectionExplanation(
        object={"type": object_type, "id": canonical_id},
        detection={
            "id": f"detection:{detection['detection_id']}",
            "detection_id": detection["detection_id"],
            "event_id": detection.get("event_id"),
            "rule_id": rule_id,
            "type": detection.get("kind") or detection.get("category"),
            "title": title,
            "severity": detection.get("severity"),
            "confidence": detection.get("confidence"),
            "evidence_class": detection.get("evidence_class"),
            "attack_mapping": attack_mapping,
        } if detection else None,
        explanation={"explanation_id": explanation_id, "summary": summary, "completeness": completeness},
        matched_conditions=conditions,
        observed_values=observed,
        evidence=evidence[:MAX_EVIDENCE],
        context={
            "flow": flow,
            "hosts": hosts,
            "process": process,
            "history": "Limited to current bounded retention window",
        },
        risk=risk,
        severity_chain=severity_chain,
        security_chain=chain,
        timeline=timeline,
        warnings=list({(w.code, w.message, w.object_id): w for w in warnings}.values()),
        attack_mapping=attack_mapping,
    )
    return result.to_dict()


def explain(*, event_id=None, detection_id=None, alert_id=None, incident_id=None) -> dict[str, Any]:
    supplied = [(kind, value) for kind, value in (
        ("event", event_id), ("detection", detection_id),
        ("alert", alert_id), ("incident", incident_id),
    ) if value not in (None, "")]
    if len(supplied) != 1:
        raise ValueError("exactly one of event_id, detection_id, alert_id, incident_id is required")
    try:
        return explain_sources(investigation_graph.load_sources(), object_type=supplied[0][0], object_id=supplied[0][1])
    except ValueError:
        raise
    except Exception:
        LOGGER.exception("Investigation explanation source failure")
        object_type, object_id = supplied[0]
        return DetectionExplanation(
            object={"type": object_type, "id": f"{object_type}:{object_id}"},
            detection=None,
            explanation={"explanation_id": None, "summary": "Explanation source is unavailable.", "completeness": "LIMITED"},
            warnings=[ExplanationWarning("EXPLANATION_SOURCE_ERROR", "Explanation sources could not be loaded", f"{object_type}:{object_id}")],
        ).to_dict()