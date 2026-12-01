"""Read-only case investigation report built from the verified case bundle."""
from __future__ import annotations

from typing import Any

import investigation_bundle


def build_case_report(case_id: str, *, depth: int = 6, timeline_limit: int = 200) -> dict[str, Any]:
    if not case_id:
        raise ValueError("case_id is required")
    bundle = investigation_bundle.build_case_bundle(
        str(case_id), depth=depth, timeline_limit=timeline_limit
    )
    lifecycle = bundle.get("lifecycle") or {}
    graph = bundle.get("graph") or {}
    attack = bundle.get("attack_path") or {}
    origin = bundle.get("origin_analysis") or {}
    timeline = bundle.get("timeline") or {}
    warnings = list(bundle.get("warnings") or [])

    completeness = lifecycle.get("completeness") or ("COMPLETE" if not warnings else "PARTIAL")
    return {
        "report_type": "CASE_INVESTIGATION",
        "schema_version": 1,
        "case_id": str(case_id),
        "read_only": True,
        "completeness": completeness,
        "summary": {
            "lifecycle_objects": len(lifecycle.get("chain") or []),
            "graph_nodes": len(graph.get("nodes") or []),
            "graph_edges": len(graph.get("edges") or []),
            "timeline_events": len(timeline.get("events") or []),
            "attack_paths": len(attack.get("paths") or []),
            "origin_candidates": len(origin.get("candidates") or []),
        },
        "lifecycle": lifecycle,
        "graph": graph,
        "timeline": timeline,
        "attack_path": attack,
        "origin_analysis": origin,
        "warnings": warnings,
        "limitations": [
            "This report summarizes observed investigation data only.",
            "Attack paths are graph relationships, not proof of malicious intent.",
            "Origin candidates are not attacker attribution.",
            "Missing telemetry may make the report PARTIAL.",
        ],
    }


def format_case_report(report: dict[str, Any]) -> str:
    summary = report.get("summary") or {}
    lines = [
        "NEXARIS CASE INVESTIGATION REPORT",
        f"Case: {report.get('case_id', 'UNKNOWN')}",
        f"Completeness: {report.get('completeness', 'UNKNOWN')}",
        "Mode: READ-ONLY",
        "",
        "SUMMARY",
        f"  Lifecycle objects: {summary.get('lifecycle_objects', 0)}",
        f"  Graph nodes: {summary.get('graph_nodes', 0)}",
        f"  Graph edges: {summary.get('graph_edges', 0)}",
        f"  Timeline events: {summary.get('timeline_events', 0)}",
        f"  Attack paths: {summary.get('attack_paths', 0)}",
        f"  Origin candidates: {summary.get('origin_candidates', 0)}",
        "",
        "WARNINGS",
    ]
    warnings = report.get("warnings") or []
    lines.extend(f"  - {item}" for item in warnings) if warnings else lines.append("  None")
    lines.extend(["", "LIMITATIONS"])
    lines.extend(f"  - {item}" for item in (report.get("limitations") or []))
    return "\n".join(lines)
