"""Evidence-based Attack Path projection for NEXARIS.

The module is deliberately read-only. It derives candidate investigation paths
from the existing Investigation Graph and never labels a node as an attacker.
A returned path means only that the graph contains the observed relationships.
"""
from __future__ import annotations

from typing import Any, Mapping


MAX_PATHS = 50
SECURITY_ANCHORS = {"detection", "alert", "incident", "case", "evidence"}


def _types(nodes: Mapping[str, Mapping[str, Any]], path: list[str]) -> list[str]:
    return [str(nodes[node].get("type") or node.split(":", 1)[0]) for node in path if node in nodes]


def _stage(types: list[str]) -> str:
    if "incident" in types or "case" in types:
        return "INCIDENT_RESPONSE"
    if "alert" in types:
        return "ALERT_TRIAGE"
    if "detection" in types:
        return "DETECTION"
    return "OBSERVATION"


def project_attack_path(graph: Mapping[str, Any], *, focus_id: str | None = None) -> dict[str, Any]:
    nodes = {str(node.get("id")): node for node in (graph.get("nodes") or []) if node.get("id")}
    paths = []
    for raw in graph.get("paths") or []:
        raw_nodes = [str(value) for value in (raw.get("nodes") or []) if str(value) in nodes]
        if len(raw_nodes) < 2:
            continue
        types = _types(nodes, raw_nodes)
        if not SECURITY_ANCHORS.intersection(types):
            continue
        relations = [str(value) for value in (raw.get("relations") or [])]
        paths.append({
            "path_id": "path:" + "->".join(raw_nodes),
            "nodes": raw_nodes,
            "relations": relations,
            "stage": _stage(types),
            "evidence_status": "OBSERVED",
            "security_interpretation": "GRAPH_RELATIONSHIP_ONLY",
        })
        if len(paths) >= MAX_PATHS:
            break

    warnings = list(graph.get("warnings") or [])
    if paths:
        warnings.append({
            "code": "ATTACK_PATH_NOT_PROOF_OF_ATTACK",
            "message": "Paths are observed graph relationships and are not proof that an attack occurred or that any node is an attacker.",
        })
    else:
        warnings.append({
            "code": "NO_SECURITY_ANCHORED_PATH",
            "message": "No graph path containing a detection, alert, incident, case or evidence object was available.",
        })
    return {
        "focus_id": graph.get("focus_id") or focus_id,
        "paths": paths,
        "path_count": len(paths),
        "warnings": warnings,
    }


def build_attack_path(*, focus_id: str | None = None, depth: int = 6, **focus_parameters: Any) -> dict[str, Any]:
    import investigation_graph
    graph = investigation_graph.build_graph(focus_id=focus_id, depth=depth, **focus_parameters)
    return project_attack_path(graph, focus_id=focus_id)
