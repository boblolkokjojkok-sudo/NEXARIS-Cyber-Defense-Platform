"""Read-only Response Report for NEXARIS.

The report summarizes the controlled response workflow recorded by
:mod:`response.approvals`: statuses, risk levels, approvals/rejections and
verification outcomes. It is read-only, performs no enforcement and never
invents actions. When no actions exist it reports ``NO_DATA``.
"""
from __future__ import annotations

from typing import Any

import response.approvals as approvals


def _action_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    for record in rows:
        result.append({
            "action_id": record.get("action_id"),
            "action_type": record.get("action_type"),
            "target": record.get("target"),
            "risk_level": record.get("risk_level"),
            "status": record.get("status"),
            "requested_by": record.get("requested_by"),
            "requires_approval": bool(record.get("requires_approval")),
            "approvals": len(record.get("approvals") or []),
            "rejections": len(record.get("rejections") or []),
            "executed_by": record.get("executed_by"),
            "verified_by": record.get("verified_by"),
            "verification_outcome": record.get("verification_outcome"),
            "playbook_id": record.get("playbook_id"),
            "incident_id": record.get("incident_id"),
            "case_id": record.get("case_id"),
        })
    return result


def build_response_report(
    *,
    incident_id: str | None = None,
    case_id: str | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """Return a read-only summary of recorded response actions."""
    if incident_id:
        rows = approvals.for_incident(incident_id)
        focus = {"kind": "incident", "id": str(incident_id)}
    elif case_id:
        rows = approvals.for_case(case_id)
        focus = {"kind": "case", "id": str(case_id)}
    else:
        rows = approvals.snapshot(limit)
        focus = {"kind": "global", "id": None}

    summary = approvals.summary(rows)
    warnings: list[str] = []
    if not rows:
        warnings.append("No response actions are recorded for this focus.")

    return {
        "report_type": "RESPONSE",
        "schema_version": 1,
        "read_only": True,
        "focus": focus,
        "data_state": "OBSERVED" if rows else "NO_DATA",
        "completeness": "COMPLETE" if not warnings else "PARTIAL",
        "summary": summary,
        "actions": _action_rows(rows),
        "warnings": warnings,
        "limitations": [
            "This report lists recorded response decisions only.",
            "The platform does not enforce any action on the network.",
            "Execution is a manually performed and recorded step.",
            "Pending actions may not yet have a verification result.",
        ],
    }


def format_response_report(report: dict[str, Any]) -> str:
    focus = report.get("focus") or {}
    summary = report.get("summary") or {}
    lines = [
        "NEXARIS RESPONSE REPORT",
        f"Focus: {focus.get('kind', 'global')}:{focus.get('id') or '-'}",
        f"Data state: {report.get('data_state', 'UNKNOWN')}",
        f"Completeness: {report.get('completeness', 'UNKNOWN')}",
        "Mode: READ-ONLY / NO ENFORCEMENT",
        "",
        "SUMMARY",
        f"  Total actions: {summary.get('total', 0)}",
        f"  Pending approval: {summary.get('pending_approval', 0)}",
        f"  Executed: {summary.get('executed', 0)}",
        f"  Verified: {summary.get('verified', 0)}",
        "",
        "STATUS",
    ]
    for name, count in sorted((summary.get("by_status") or {}).items()):
        lines.append(f"  {name}: {count}")
    lines.append("RISK")
    for name, count in sorted((summary.get("by_risk") or {}).items()):
        lines.append(f"  {name}: {count}")
    lines.extend(["", "ACTIONS"])
    actions = report.get("actions") or []
    if actions:
        for item in actions:
            lines.append(
                f"  {item.get('action_id')} | {item.get('action_type')} | {item.get('target')} | "
                f"{item.get('risk_level')} | {item.get('status')}"
            )
    else:
        lines.append("  NO DATA")
    lines.extend(["", "LIMITATIONS"])
    lines.extend(f"  - {item}" for item in (report.get("limitations") or []))
    return "\n".join(lines)
