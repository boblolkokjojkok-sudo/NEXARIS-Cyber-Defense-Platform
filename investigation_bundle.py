"""Read-only case investigation bundle for NEXARIS.

Combines the existing lifecycle, graph, timeline, attack-path and origin
projections into one deterministic case-centric contract. It performs no
mutation and does not add security attribution.
"""
from __future__ import annotations

from typing import Any


def build_case_bundle(case_id: str, *, depth: int = 6, timeline_limit: int = 200) -> dict[str, Any]:
    if not case_id:
        raise ValueError("case_id is required")
    case_id = str(case_id)
    lifecycle = __import__("investigation_lifecycle").snapshot(object_type="case", object_id=case_id)
    graph = __import__("investigation_graph").build_graph(case_id=case_id, depth=depth)
    attack = __import__("attack_path").project_attack_path(graph, focus_id=f"case:{case_id}")
    origin = __import__("origin_analysis").project_origin_analysis(graph, focus_id=f"case:{case_id}")
    timeline = __import__("investigation_timeline").build_timeline(case_id=case_id, limit=timeline_limit, offset=0)
    warnings = []
    for section in (lifecycle, graph, attack, origin, timeline):
        warnings.extend(section.get("warnings") or [])
    return {
        "case_id": case_id,
        "read_only": True,
        "lifecycle": lifecycle,
        "graph": graph,
        "attack_path": attack,
        "origin_analysis": origin,
        "timeline": timeline,
        "warnings": warnings,
    }
