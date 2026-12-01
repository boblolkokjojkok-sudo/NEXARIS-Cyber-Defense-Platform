"""Read-only DFIR Report for NEXARIS.

The DFIR report focuses on evidence traceability: it inventories case evidence,
projects the unified forensic timeline, and lists the audit chain relevant to a
case or incident. It never includes packet payloads, never fabricates hashes and
never claims an integrity guarantee that is not actually implemented.
"""
from __future__ import annotations

import json
from typing import Any

import audit_log
import case_manager
import investigation_timeline
import response.approvals as response_approvals


def _focused_cases(case_id: str | None, incident_id: str | None) -> list[dict[str, Any]]:
    cases = case_manager.snapshot(limit=500)
    if case_id:
        return [c for c in cases if str(c.get("case_id")) == str(case_id)]
    if incident_id:
        return [c for c in cases if str(c.get("incident_id")) == str(incident_id)]
    return []


def _evidence_inventory(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    inventory: list[dict[str, Any]] = []
    for case in cases:
        for item in case.get("evidence") or []:
            if not isinstance(item, dict):
                continue
            inventory.append({
                "evidence_id": item.get("evidence_id"),
                "case_id": item.get("case_id"),
                "created_at": item.get("created_at"),
                "kind": item.get("kind"),
                "ref_id": item.get("ref_id"),
                "label": item.get("label"),
            })
    return sorted(inventory, key=lambda row: (str(row.get("created_at") or ""), str(row.get("evidence_id") or "")))


def _response_inventory(case_id: str | None, incident_id: str | None) -> list[dict[str, Any]]:
    if case_id:
        rows = response_approvals.for_case(case_id)
    elif incident_id:
        rows = response_approvals.for_incident(incident_id)
    else:
        rows = []
    return [
        {
            "action_id": record.get("action_id"),
            "action_type": record.get("action_type"),
            "target": record.get("target"),
            "risk_level": record.get("risk_level"),
            "status": record.get("status"),
            "requested_by": record.get("requested_by"),
            "executed_by": record.get("executed_by"),
            "verified_by": record.get("verified_by"),
            "verification_outcome": record.get("verification_outcome"),
        }
        for record in rows
    ]


def _audit_chain(records: list[dict[str, Any]], focus_id: str | None) -> list[dict[str, Any]]:
    if not focus_id:
        return records
    matched: list[dict[str, Any]] = []
    for entry in records:
        try:
            haystack = json.dumps(entry.get("details") or {}, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            haystack = ""
        if str(focus_id) in haystack:
            matched.append(entry)
    return matched


def build_dfir_report(
    *,
    incident_id: str | None = None,
    case_id: str | None = None,
    timeline_limit: int = 200,
    audit_limit: int = 200,
) -> dict[str, Any]:
    if not incident_id and not case_id:
        raise ValueError("incident_id or case_id is required")
    focus_id = str(case_id or incident_id)

    cases = _focused_cases(case_id, incident_id)
    evidence = _evidence_inventory(cases)
    audit = _audit_chain(audit_log.recent(audit_limit), focus_id)
    response_inventory = _response_inventory(case_id, incident_id)

    if case_id:
        timeline = investigation_timeline.build_timeline(case_id=case_id, limit=timeline_limit, offset=0)
    else:
        timeline = investigation_timeline.build_timeline(incident_id=incident_id, limit=timeline_limit, offset=0)

    warnings: list[str] = []
    warnings.extend(timeline.get("warnings") or [])
    if not cases:
        warnings.append("No case is linked to this focus; evidence inventory is empty.")
    if not evidence:
        warnings.append("No evidence records are stored for this focus.")
    if not audit:
        warnings.append("No audit entries reference this focus.")

    return {
        "report_type": "DFIR",
        "schema_version": 1,
        "read_only": True,
        "focus_id": focus_id,
        "focus": {"case_id": case_id, "incident_id": incident_id},
        "completeness": "COMPLETE" if not warnings else "PARTIAL",
        "summary": {
            "cases": len(cases),
            "evidence": len(evidence),
            "timeline_events": len(timeline.get("events") or []),
            "audit_entries": len(audit),
            "response_actions": len(response_inventory),
        },
        "evidence_inventory": evidence,
        "response_inventory": response_inventory,
        "forensic_timeline": timeline,
        "audit_chain": audit,
        "integrity": {
            "payload_storage": False,
            "hash_chaining": "SHA256_LOCAL",
            "audit_verification": audit_log.verify(),
            "worm_or_object_lock": "NOT_IMPLEMENTED",
        },
        "warnings": warnings,
        "limitations": [
            "Evidence inventory lists stored references only; payload contents are not included.",
            "Audit chain lists local append-only records; no external immutable storage is configured.",
            "Forensic timeline is bounded and may omit older objects.",
            "No integrity guarantee is claimed beyond what the platform actually implements.",
        ],
    }


def format_dfir_report(report: dict[str, Any]) -> str:
    summary = report.get("summary") or {}
    lines = [
        "NEXARIS DFIR REPORT",
        f"Focus: {report.get('focus_id', 'UNKNOWN')}",
        f"Completeness: {report.get('completeness', 'UNKNOWN')}",
        "Mode: READ-ONLY",
        "",
        "SUMMARY",
        f"  Cases: {summary.get('cases', 0)}",
        f"  Evidence: {summary.get('evidence', 0)}",
        f"  Timeline events: {summary.get('timeline_events', 0)}",
        f"  Audit entries: {summary.get('audit_entries', 0)}",
        f"  Response actions: {summary.get('response_actions', 0)}",
        "",
        "EVIDENCE INVENTORY",
    ]
    evidence = report.get("evidence_inventory") or []
    if evidence:
        for item in evidence:
            lines.append(f"  {item.get('evidence_id')} | {item.get('kind')} | {item.get('ref_id')} | {item.get('label')}")
    else:
        lines.append("  NO DATA")
    lines.extend(["", "RESPONSE INVENTORY"])
    response = report.get("response_inventory") or []
    if response:
        for item in response:
            lines.append(f"  {item.get('action_id')} | {item.get('action_type')} | {item.get('target')} | {item.get('risk_level')} | {item.get('status')}")
    else:
        lines.append("  NO DATA")
    lines.extend(["", "WARNINGS"])
    warnings = report.get("warnings") or []
    lines.extend(f"  - {item}" for item in warnings) if warnings else lines.append("  None")
    lines.extend(["", "LIMITATIONS"])
    lines.extend(f"  - {item}" for item in (report.get("limitations") or []))
    return "\n".join(lines)
