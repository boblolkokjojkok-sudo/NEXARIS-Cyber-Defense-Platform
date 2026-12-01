"""Read-only NEXARIS report registry.

Single entry point that maps stable report-type identifiers to deterministic,
read-only builders. It composes existing snapshots and investigation
projections and never invents telemetry, relationships or attribution.
"""
from __future__ import annotations

from typing import Any

import investigation_report
from core import evidence
from reports import dfir, executive, incident, lessons, posture, response

REPORT_TYPES: dict[str, dict[str, Any]] = {
    "SECURITY_POSTURE": {
        "title": "Security Posture Report",
        "description": "Read-only security posture derived from live analyzer snapshots.",
        "requires": [],
    },
    "EXECUTIVE": {
        "title": "Executive Report",
        "description": "High-level posture, incident and case summary for decision makers.",
        "requires": [],
    },
    "CASE_INVESTIGATION": {
        "title": "Case Investigation Report",
        "description": "Read-only investigation report over a verified case bundle.",
        "requires": ["case_id"],
    },
    "INCIDENT": {
        "title": "Incident Report",
        "description": "Read-only incident report over existing investigation projections.",
        "requires": ["incident_id"],
    },
    "DFIR": {
        "title": "DFIR Report",
        "description": "Read-only evidence inventory, forensic timeline and audit chain.",
        "requires": ["case_id or incident_id"],
    },
    "RESPONSE": {
        "title": "Response Report",
        "description": "Read-only summary of recorded controlled response actions.",
        "requires": [],
    },
    "LESSONS": {
        "title": "Lessons Learned Report",
        "description": "Read-only learning signals from detections, cases, incidents and response.",
        "requires": [],
    },
}


def list_reports() -> list[dict[str, Any]]:
    """Return stable report-type metadata sorted by identifier."""
    return [{"report_type": name, **meta} for name, meta in sorted(REPORT_TYPES.items())]


def _with_evidence(report: dict[str, Any]) -> dict[str, Any]:
    """Attach the shared evidence-classification section to a report."""
    if isinstance(report, dict):
        report.setdefault("evidence", evidence.for_report(report))
    return report


def build_report(report_type: str, **params: Any) -> dict[str, Any]:
    """Dispatch to the read-only builder for ``report_type``."""
    key = str(report_type or "").upper()
    if key not in REPORT_TYPES:
        raise ValueError(f"unknown report type: {report_type}")
    if key == "SECURITY_POSTURE":
        return _with_evidence(posture.build_security_posture_report())
    if key == "EXECUTIVE":
        return _with_evidence(executive.build_executive_report())
    if key == "INCIDENT":
        incident_id = params.get("incident_id")
        if not incident_id:
            raise ValueError("incident_id is required for INCIDENT")
        return _with_evidence(incident.build_incident_report(
            str(incident_id),
            depth=int(params.get("depth") or 6),
            timeline_limit=int(params.get("timeline_limit") or 200),
        ))
    if key == "DFIR":
        if not params.get("case_id") and not params.get("incident_id"):
            raise ValueError("incident_id or case_id is required for DFIR")
        return _with_evidence(dfir.build_dfir_report(
            incident_id=params.get("incident_id"),
            case_id=params.get("case_id"),
            timeline_limit=int(params.get("timeline_limit") or 200),
            audit_limit=int(params.get("audit_limit") or 200),
        ))
    if key == "RESPONSE":
        return _with_evidence(response.build_response_report(
            incident_id=params.get("incident_id"),
            case_id=params.get("case_id"),
            limit=int(params.get("limit") or 200),
        ))
    if key == "LESSONS":
        return _with_evidence(lessons.build_lessons_report(limit=int(params.get("limit") or 500)))
    case_id = params.get("case_id")
    if not case_id:
        raise ValueError("case_id is required for CASE_INVESTIGATION")
    return _with_evidence(investigation_report.build_case_report(
        str(case_id),
        depth=int(params.get("depth") or 6),
        timeline_limit=int(params.get("timeline_limit") or 200),
    ))
