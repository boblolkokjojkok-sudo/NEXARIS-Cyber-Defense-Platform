"""Deterministic Origin Analysis over the existing Investigation Graph.

Origin analysis identifies upstream graph candidates. It does not attribute an
attack to an IP, host, process, user or domain without independent evidence.
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Any, Mapping


MAX_CANDIDATES = 25
ORIGIN_TYPES = {"packet", "flow", "host", "process"}


def _node_type(node_id: str, node: Mapping[str, Any]) -> str:
    return str(node.get("type") or node_id.split(":", 1)[0])


def project_origin_analysis(graph: Mapping[str, Any], *, focus_id: str | None = None) -> dict[str, Any]:
    nodes = {str(node.get("id")): node for node in (graph.get("nodes") or []) if node.get("id")}
    edges = [edge for edge in (graph.get("edges") or []) if edge.get("source") in nodes and edge.get("target") in nodes]
    focus = graph.get("focus_id") or focus_id
    warnings = list(graph.get("warnings") or [])
    if not focus or focus not in nodes:
        warnings.append({"code": "ORIGIN_FOCUS_UNAVAILABLE", "message": "A valid graph focus is required for origin analysis."})
        return {"focus_id": focus, "candidates": [], "paths": [], "warnings": warnings}

    reverse: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for edge in edges:
        reverse[str(edge["target"])].append((str(edge["source"]), str(edge.get("relation") or "UNKNOWN")))

    candidates = []
    queue = deque([(focus, [focus], [])])
    seen = {(focus, 0)}
    while queue and len(candidates) < MAX_CANDIDATES:
        current, path, relations = queue.popleft()
        parents = sorted(reverse.get(current, []), key=lambda item: (item[0], item[1]))
        if not parents:
            node = nodes[current]
            node_type = _node_type(current, node)
            if node_type in ORIGIN_TYPES:
                candidates.append({
                    "origin_id": current,
                    "origin_type": node_type,
                    "path": list(reversed(path)),
                    "relations": list(reversed(relations)),
                    "evidence_status": "OBSERVED",
                    "attribution": "UNKNOWN",
                })
            continue
        for parent, relation in parents:
            if parent in path or len(path) >= 8:
                continue
            state = (parent, len(path))
            if state in seen:
                continue
            seen.add(state)
            queue.append((parent, [*path, parent], [*relations, relation]))

    candidates.sort(key=lambda item: (len(item["path"]), item["origin_id"]))
    if candidates:
        warnings.append({
            "code": "ORIGIN_IS_CANDIDATE_ONLY",
            "message": "Upstream roots are observed graph candidates. They are not confirmed attack origins or attacker identities.",
        })
    else:
        warnings.append({
            "code": "NO_ORIGIN_CANDIDATE",
            "message": "No upstream packet, flow, host or process root was available in the bounded graph projection.",
        })

    return {"focus_id": focus, "candidates": candidates[:MAX_CANDIDATES], "paths": [x["path"] for x in candidates[:MAX_CANDIDATES]], "warnings": warnings}


def build_origin_analysis(*, focus_id: str | None = None, depth: int = 6, **focus_parameters: Any) -> dict[str, Any]:
    import investigation_graph
    graph = investigation_graph.build_graph(focus_id=focus_id, depth=depth, **focus_parameters)
    return project_origin_analysis(graph, focus_id=focus_id)
