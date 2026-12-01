"""Read-only Lessons Learned (LEARN) report for NEXARIS.

The report derives deterministic learning signals from existing data: detection
history, cases, incidents, alerts and recorded response actions. It reports which
rules fired, case/incident outcomes and coverage signals, then produces
condition-based recommendations. It never invents telemetry and treats an empty
dataset as ``NO_DATA``.
"""
from __future__ import annotations

from typing import Any

import alert_manager
import case_manager
import incident_manager
import response.approvals as approvals
from security import detection_pipeline


def _rule_counts(history: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in history:
        rule_id = str(row.get("rule_id") or "UNKNOWN")
        counts[rule_id] = counts.get(rule_id, 0) + 1
    return counts


def _category_counts(history: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in history:
        category = str(row.get("category") or "unknown")
        counts[category] = counts.get(category, 0) + 1
    return counts


def _by_field(rows: list[dict[str, Any]], field: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        name = str(row.get(field) or "UNKNOWN").upper()
        counts[name] = counts.get(name, 0) + 1
    return counts


def _recommendations(
    *,
    data_state: str,
    rule_counts: dict[str, int],
    cases: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    response_summary: dict[str, Any],
) -> list[str]:
    recommendations: list[str] = []
    if data_state == "NO_DATA":
        recommendations.append("No detection, case or incident history is available to learn from.")
        return recommendations

    if rule_counts:
        top_rule, top_count = max(rule_counts.items(), key=lambda item: item[1])
        recommendations.append(f"Review rule {top_rule} for tuning; it produced the most observations ({top_count}).")

    closed_cases = [c for c in cases if str(c.get("status")) == "CLOSED"]
    if cases and not closed_cases:
        recommendations.append("No cases are closed; review open cases for lessons learned.")
    no_evidence = [c for c in closed_cases if not (c.get("evidence") or [])]
    if no_evidence:
        recommendations.append(f"{len(no_evidence)} closed case(s) have no linked evidence; review evidence capture.")

    closed_incidents = [i for i in incidents if str(i.get("status")) == "CLOSED"]
    if incidents and not closed_incidents:
        recommendations.append("No incidents are closed; complete incident closure to capture lessons.")

    pending = int(response_summary.get("pending_approval") or 0)
    if pending > 0:
        recommendations.append(f"{pending} response action(s) remain pending approval; resolve the response workflow.")

    if not recommendations:
        recommendations.append("No lessons-learned action required from currently observed data.")
    return recommendations


def build_lessons_report(limit: int = 500) -> dict[str, Any]:
    """Return a read-only lessons-learned report from existing data."""
    history = detection_pipeline.snapshot(limit).get("history", [])
    cases = case_manager.snapshot(limit=500) or []
    incidents = incident_manager.snapshot() or []
    alerts = alert_manager.snapshot() or []
    response_summary = approvals.summary()

    rule_counts = _rule_counts(history)
    category_counts = _category_counts(history)
    data_state = "OBSERVED" if (history or cases or incidents or alerts) else "NO_DATA"

    return {
        "report_type": "LESSONS",
        "schema_version": 1,
        "read_only": True,
        "data_state": data_state,
        "summary": {
            "detections": len(history),
            "distinct_rules": len(rule_counts),
            "cases": len(cases),
            "incidents": len(incidents),
            "alerts": len(alerts),
            "response_actions": int(response_summary.get("total") or 0),
        },
        "detections": {
            "by_rule": dict(sorted(rule_counts.items(), key=lambda item: (-item[1], item[0]))),
            "by_category": dict(sorted(category_counts.items())),
        },
        "cases": {
            "by_status": _by_field(cases, "status"),
            "by_priority": _by_field(cases, "priority"),
        },
        "incidents": {
            "by_status": _by_field(incidents, "status"),
            "by_severity": _by_field(incidents, "severity"),
        },
        "response": response_summary,
        "recommendations": _recommendations(
            data_state=data_state,
            rule_counts=rule_counts,
            cases=cases,
            incidents=incidents,
            response_summary=response_summary,
        ),
        "limitations": [
            "Learning signals are derived from local session data only.",
            "Rule frequency is not a measure of correctness; review context before tuning.",
            "Absence of cases or incidents is not proof of a mature detection program.",
        ],
    }


def format_lessons_report(report: dict[str, Any]) -> str:
    summary = report.get("summary") or {}
    lines = [
        "NEXARIS LESSONS LEARNED REPORT",
        f"Data state: {report.get('data_state', 'UNKNOWN')}",
        "Mode: READ-ONLY",
        "",
        "SUMMARY",
        f"  Detections: {summary.get('detections', 0)}",
        f"  Distinct rules: {summary.get('distinct_rules', 0)}",
        f"  Cases: {summary.get('cases', 0)}",
        f"  Incidents: {summary.get('incidents', 0)}",
        f"  Alerts: {summary.get('alerts', 0)}",
        f"  Response actions: {summary.get('response_actions', 0)}",
        "",
        "TOP RULES",
    ]
    by_rule = (report.get("detections") or {}).get("by_rule") or {}
    if by_rule:
        for rule_id, count in list(by_rule.items())[:10]:
            lines.append(f"  {rule_id}: {count}")
    else:
        lines.append("  NO DATA")
    lines.extend(["", "RECOMMENDATIONS"])
    lines.extend(f"  - {item}" for item in (report.get("recommendations") or []))
    lines.extend(["", "LIMITATIONS"])
    lines.extend(f"  - {item}" for item in (report.get("limitations") or []))
    return "\n".join(lines)
