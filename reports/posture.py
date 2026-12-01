"""Read-only Security Posture Report for NEXARIS.

The report composes existing analyzer snapshots into a bounded, deterministic
posture summary. It never invents telemetry: when a data source is empty or
unavailable the report records ``NO_DATA`` / ``UNAVAILABLE`` instead of a
fabricated value, and it does not compute a synthetic risk score.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import alert_manager
import analyzer_health
import case_manager
import incident_manager
import soc_dashboard
from core.contracts import ENGINE_VERSION, EVENT_SCHEMA_VERSION, PLATFORM_VERSION

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _severity_bucket() -> dict[str, int]:
    return {severity: 0 for severity in SEVERITIES}


def _count_by(values: list[dict[str, Any]], key: str) -> dict[str, int]:
    bucket: dict[str, int] = {}
    for value in values or []:
        name = str((value or {}).get(key) or "UNKNOWN").upper()
        bucket[name] = bucket.get(name, 0) + 1
    return bucket


def _top_alerts(alerts: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    ordered = sorted(
        alerts or [],
        key=lambda item: (int(item.get("risk_score") or 0), float(item.get("updated_at") or 0)),
        reverse=True,
    )
    return [
        {
            "alert_id": item.get("alert_id"),
            "severity": item.get("severity"),
            "risk_label": item.get("risk_label"),
            "risk_score": int(item.get("risk_score") or 0),
            "status": item.get("status"),
            "event_type": item.get("event_type"),
        }
        for item in ordered[:limit]
    ]


def _top_incidents(incidents: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    ordered = sorted(
        incidents or [],
        key=lambda item: (int(item.get("risk_score") or 0), float(item.get("updated_at") or 0)),
        reverse=True,
    )
    return [
        {
            "incident_id": item.get("incident_id"),
            "severity": item.get("severity"),
            "risk_label": item.get("risk_label"),
            "risk_score": int(item.get("risk_score") or 0),
            "status": item.get("status"),
            "title": item.get("title"),
            "alerts": len(item.get("alert_ids") or []),
        }
        for item in ordered[:limit]
    ]


def build_security_posture_report() -> dict[str, Any]:
    """Return a deterministic read-only posture report from current snapshots."""
    dashboard = soc_dashboard.snapshot() or {}
    alerts = alert_manager.snapshot() or []
    incidents = incident_manager.snapshot() or []
    cases = case_manager.snapshot(limit=200) or []
    health = analyzer_health.snapshot() or {}

    severity = _severity_bucket()
    for name, count in (dashboard.get("security_events") or {}).items():
        key = str(name).upper()
        if key in severity:
            severity[key] += int(count or 0)

    totals = {
        "packets": int(dashboard.get("packets") or 0),
        "bytes": int(dashboard.get("bytes") or 0),
        "flows": int(dashboard.get("flows") or 0),
        "active_flows": int(dashboard.get("active_flows") or 0),
        "hosts": int(dashboard.get("hosts") or 0),
        "security_events": int(dashboard.get("security_events_total") or 0),
        "alerts": len(alerts),
        "incidents": len(incidents),
        "cases": len(cases),
    }

    performance = health.get("performance") or {}
    return {
        "report_type": "SECURITY_POSTURE",
        "schema_version": 1,
        "read_only": True,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "platform": {
            "product": "NEXARIS",
            "version": PLATFORM_VERSION,
            "network_engine": ENGINE_VERSION,
            "event_schema": EVENT_SCHEMA_VERSION,
        },
        "capture": {
            "mode": dashboard.get("capture_mode") or "UNKNOWN",
            "status": dashboard.get("capture_status") or "UNKNOWN",
            "active": bool(dashboard.get("capture_active")),
            "interface": dashboard.get("capture_interface"),
            "local_ip": dashboard.get("local_ip"),
            "error": dashboard.get("capture_error"),
        },
        "posture": {
            "data_state": "OBSERVED" if any(totals.values()) else "NO_DATA",
            "severity": severity,
            "alert_severity": _count_by(alerts, "severity"),
            "incident_severity": _count_by(incidents, "severity"),
            "case_priority": _count_by(cases, "priority"),
            "case_status": _count_by(cases, "status"),
        },
        "totals": totals,
        "top_risk_alerts": _top_alerts(alerts),
        "top_incidents": _top_incidents(incidents),
        "health": {
            "running": bool(health.get("running")),
            "threads": health.get("threads"),
            "analyzer_errors": sum(int(value or 0) for value in (health.get("analysis_errors") or {}).values()),
            "packets_analyzed": int(performance.get("packets_analyzed") or 0),
            "avg_packet_latency_ms": performance.get("avg_packet_latency_ms", 0.0),
            "max_packet_latency_ms": performance.get("max_packet_latency_ms", 0.0),
            "recent_latency_p95_ms": performance.get("recent_latency_p95_ms", 0.0),
        },
        "sources": {
            "dashboard": "READY" if dashboard else "UNAVAILABLE",
            "alerts": "READY" if alerts else "NO_DATA",
            "incidents": "READY" if incidents else "NO_DATA",
            "cases": "READY" if cases else "NO_DATA",
            "health": "READY" if health else "UNAVAILABLE",
        },
        "limitations": [
            "Posture is derived from local analyzer snapshots only.",
            "Absence of alerts or incidents is not proof of a secure environment.",
            "No risk score is fabricated when telemetry is missing.",
        ],
    }
