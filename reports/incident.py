"""Read-only Incident Report for NEXARIS.

The report composes existing incident facts and investigation projections
(graph, timeline, attack path, origin analysis, lifecycle) into a deterministic
incident-centric contract. It is read-only and never invents telemetry,
relationships, confidence or attribution.
"""
from __future__ import annotations

from typing import Any

import attack_path
import investigation_engine
import investigation_graph
import investigation_lifecycle
import investigation_timeline
import mitre_attack
import origin_analysis
import response.approvals as response_approvals


def _affected_assets(case: dict[str, Any]) -> list[dict[str, Any]]:
    summary = case.get("summary") or {}
    assets: dict[str, dict[str, Any]] = {}
    for ip, count in summary.get("top_sources") or []:
        assets.setdefault(str(ip), {"ip": str(ip), "role": "observed_source", "events": 0})
        assets[str(ip)]["events"] += int(count or 0)
    for ip, count in summary.get("top_destinations") or []:
        assets.setdefault(str(ip), {"ip": str(ip), "role": "observed_destination", "events": 0})
        assets[str(ip)]["events"] += int(count or 0)
    return sorted(assets.values(), key=lambda item: (-int(item["events"]), item["ip"]))


def _attack_mapping_section(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Map the incident's recorded detector IDs to the curated ATT&CK subset."""
    rows = [{"rule_id": event.get("rule_id")} for event in events or [] if event.get("rule_id")]
    summary = mitre_attack.summarize(rows)
    techniques: dict[str, dict[str, str]] = {}
    for row in rows:
        for technique in mitre_attack.lookup(row["rule_id"])["techniques"]:
            techniques[technique["technique_id"]] = technique
    return {
        "data_state": "OBSERVED" if rows else "NO_DATA",
        "catalog_version": mitre_attack.CATALOG_VERSION,
        "detector_ids": summary["total"],
        "mapped_detectors": summary["mapped"],
        "techniques": sorted(techniques.values(), key=lambda item: item["technique_id"]),
        "by_technique": summary["by_technique"],
        "limitations": list(mitre_attack.LIMITATIONS),
    }


def _response_section(incident_id: str) -> dict[str, Any]:
    rows = response_approvals.for_incident(incident_id)
    return {
        "data_state": "OBSERVED" if rows else "NO_DATA",
        "summary": response_approvals.summary(rows),
        "actions": [
            {
                "action_id": record.get("action_id"),
                "action_type": record.get("action_type"),
                "target": record.get("target"),
                "risk_level": record.get("risk_level"),
                "status": record.get("status"),
                "verification_outcome": record.get("verification_outcome"),
            }
            for record in rows
        ],
    }


def _recommendations(incident: dict[str, Any], summary: dict[str, Any], response: dict[str, Any] | None = None) -> list[str]:
    recommendations: list[str] = []
    severity = str(incident.get("severity") or "INFO").upper()
    status = str(incident.get("status") or "UNKNOWN").upper()
    if severity in {"CRITICAL", "HIGH"}:
        recommendations.append(f"Prioritize triage of {severity} incident {incident.get('incident_id')}.")
    if status == "OPEN":
        recommendations.append("Assign an analyst and move the incident to IN_PROGRESS.")
    if int(summary.get("event_count") or 0) == 0:
        recommendations.append("No linked security events resolved; verify alert-to-event links before closing.")
    response_summary = (response or {}).get("summary") or {}
    pending = int(response_summary.get("pending_approval") or 0)
    if pending > 0:
        recommendations.append(f"{pending} response action(s) await maker-checker approval.")
    if not recommendations:
        recommendations.append("No incident-driven action required from currently observed data.")
    return recommendations


def build_incident_report(incident_id: str, *, depth: int = 6, timeline_limit: int = 200) -> dict[str, Any]:
    if not incident_id:
        raise ValueError("incident_id is required")
    incident_id = str(incident_id)
    case = investigation_engine.build_incident(incident_id)
    if not case:
        raise ValueError(f"incident not found: {incident_id}")

    incident = case.get("incident") or {}
    summary = case.get("summary") or {}
    graph = investigation_graph.build_graph(incident_id=incident_id, depth=depth)
    attack = attack_path.project_attack_path(graph, focus_id=f"incident:{incident_id}")
    origin = origin_analysis.project_origin_analysis(graph, focus_id=f"incident:{incident_id}")
    timeline = investigation_timeline.build_timeline(incident_id=incident_id, limit=timeline_limit, offset=0)
    lifecycle = investigation_lifecycle.snapshot(object_type="incident", object_id=incident_id)
    response = _response_section(incident_id)

    warnings: list[str] = []
    for section in (graph, attack, origin, timeline, lifecycle):
        warnings.extend(section.get("warnings") or [])

    return {
        "report_type": "INCIDENT",
        "schema_version": 1,
        "read_only": True,
        "incident_id": incident_id,
        "completeness": "COMPLETE" if not warnings else "PARTIAL",
        "facts": {
            "title": incident.get("title"),
            "severity": incident.get("severity"),
            "status": incident.get("status"),
            "risk_score": incident.get("risk_score", 0),
            "risk_label": incident.get("risk_label", "INFO"),
            "event_types": summary.get("event_types") or [],
        },
        "summary": summary,
        "affected_assets": _affected_assets(case),
        "alerts": case.get("alerts") or [],
        "events": case.get("events") or [],
        "flows": case.get("flows") or [],
        "lifecycle": lifecycle,
        "graph": graph,
        "timeline": timeline,
        "attack_path": attack,
        "origin_analysis": origin,
        "attack_mapping": _attack_mapping_section(case.get("events") or []),
        "response": response,
        "recommendations": _recommendations(incident, summary, response),
        "warnings": warnings,
        "limitations": [
            "This report summarizes observed investigation data only.",
            "Affected assets are observed endpoints, not confirmed victims or attackers.",
            "Attack paths are graph relationships, not proof of malicious intent.",
            "Origin candidates are not attacker attribution.",
            "Missing telemetry may make the report PARTIAL.",
        ],
    }


def format_incident_report(report: dict[str, Any]) -> str:
    facts = report.get("facts") or {}
    summary = report.get("summary") or {}
    lines = [
        "NEXARIS INCIDENT REPORT",
        f"Incident: {report.get('incident_id', 'UNKNOWN')}",
        f"Title: {facts.get('title', 'UNKNOWN')}",
        f"Severity: {facts.get('severity', 'UNKNOWN')} | Status: {facts.get('status', 'UNKNOWN')}",
        f"Completeness: {report.get('completeness', 'UNKNOWN')}",
        "Mode: READ-ONLY",
        "",
        "SUMMARY",
        f"  Alerts: {summary.get('alert_count', 0)}",
        f"  Events: {summary.get('event_count', 0)}",
        f"  Flows: {summary.get('flow_count', 0)}",
        "",
        "AFFECTED ASSETS",
    ]
    assets = report.get("affected_assets") or []
    if assets:
        for asset in assets:
            lines.append(f"  {asset.get('ip')} ({asset.get('role')}) events={asset.get('events', 0)}")
    else:
        lines.append("  NO DATA")
    lines.extend(["", "RESPONSE"])
    response = report.get("response") or {}
    response_summary = response.get("summary") or {}
    lines.append(f"  Data state: {response.get('data_state', 'UNKNOWN')}")
    lines.append(f"  Actions: {response_summary.get('total', 0)} | pending: {response_summary.get('pending_approval', 0)} | verified: {response_summary.get('verified', 0)}")
    lines.extend(["", "ATT&CK MAPPING"])
    attack_mapping = report.get("attack_mapping") or {}
    lines.append(f"  Data state: {attack_mapping.get('data_state', 'UNKNOWN')} | catalog: {attack_mapping.get('catalog_version', 'UNKNOWN')}")
    techniques = attack_mapping.get("techniques") or []
    if techniques:
        for technique in techniques:
            lines.append(f"  {technique.get('technique_id')} {technique.get('name')} ({technique.get('tactic')})")
    else:
        lines.append("  NO MAPPED TECHNIQUE")
    lines.extend(["", "RECOMMENDATIONS"])
    lines.extend(f"  - {item}" for item in (report.get("recommendations") or []))
    lines.extend(["", "LIMITATIONS"])
    lines.extend(f"  - {item}" for item in (report.get("limitations") or []))
    return "\n".join(lines)
