"""Read-only Executive Report for NEXARIS.

The executive report is derived from the Security Posture Report so that both
views stay consistent. It adds deterministic, condition-based recommendations
and a text formatter; it does not introduce new telemetry or attribution.
"""
from __future__ import annotations

from typing import Any

from reports import posture


def _recommendations(report: dict[str, Any]) -> list[str]:
    posture_block = report.get("posture") or {}
    health = report.get("health") or {}
    recommendations: list[str] = []

    if posture_block.get("data_state") == "NO_DATA":
        recommendations.append("No telemetry observed; start capture to enable posture assessment.")

    incident_severity = posture_block.get("incident_severity") or {}
    critical = int(incident_severity.get("CRITICAL", 0))
    high = int(incident_severity.get("HIGH", 0))
    if critical > 0:
        recommendations.append(f"Review {critical} CRITICAL incident(s) in the incident workspace.")
    if high > 0:
        recommendations.append(f"Triage {high} HIGH incident(s).")

    if int(health.get("analyzer_errors") or 0) > 0:
        recommendations.append("Investigate analyzer errors reported by the health snapshot.")

    if not recommendations:
        recommendations.append("No posture-driven action required from currently observed data.")
    return recommendations


def build_executive_report() -> dict[str, Any]:
    """Return a read-only executive summary derived from the posture report."""
    base = posture.build_security_posture_report()
    return {
        "report_type": "EXECUTIVE",
        "schema_version": 1,
        "read_only": True,
        "generated_at": base.get("generated_at"),
        "platform": base.get("platform"),
        "data_state": (base.get("posture") or {}).get("data_state", "UNKNOWN"),
        "totals": base.get("totals"),
        "posture": base.get("posture"),
        "top_risk_alerts": base.get("top_risk_alerts"),
        "top_incidents": base.get("top_incidents"),
        "health": base.get("health"),
        "recommendations": _recommendations(base),
        "limitations": list(base.get("limitations") or []),
    }


def format_executive_report(report: dict[str, Any]) -> str:
    totals = report.get("totals") or {}
    posture_block = report.get("posture") or {}
    severity = posture_block.get("severity") or {}
    lines = [
        "NEXARIS EXECUTIVE REPORT",
        f"Data state: {report.get('data_state', 'UNKNOWN')}",
        f"Generated: {report.get('generated_at', 'UNKNOWN')}",
        "Mode: READ-ONLY",
        "",
        "TOTALS",
        f"  Packets: {totals.get('packets', 0)}",
        f"  Flows: {totals.get('flows', 0)}",
        f"  Hosts: {totals.get('hosts', 0)}",
        f"  Security events: {totals.get('security_events', 0)}",
        f"  Alerts: {totals.get('alerts', 0)}",
        f"  Incidents: {totals.get('incidents', 0)}",
        f"  Cases: {totals.get('cases', 0)}",
        "",
        "SEVERITY",
    ]
    for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        lines.append(f"  {name}: {int(severity.get(name, 0))}")
    lines.extend(["", "RECOMMENDATIONS"])
    lines.extend(f"  - {item}" for item in (report.get("recommendations") or []))
    lines.extend(["", "LIMITATIONS"])
    lines.extend(f"  - {item}" for item in (report.get("limitations") or []))
    return "\n".join(lines)
