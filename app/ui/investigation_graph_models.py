"""Typed presentation models for the read-only Investigation Graph UI."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
import json
from typing import Any, Mapping


KNOWN_NODE_TYPES = (
    "packet", "flow", "host", "process", "event",
    "detection", "alert", "incident", "case", "evidence",
)
KNOWN_RELATIONS = (
    "BELONGS_TO_FLOW", "SOURCE_HOST", "DESTINATION_HOST",
    "OWNED_BY_PROCESS", "FLOW_EVENT", "HOST_PROCESS",
    "EVENT_DETECTION", "EVENT_ALERT", "ALERT_INCIDENT",
    "INCIDENT_CASE", "CASE_EVIDENCE",
)
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass(frozen=True, slots=True)
class GraphNode:
    id: str
    type: str
    label: str
    metadata: Mapping[str, Any] = field(default_factory=dict)
    severity: str = "INFO"


@dataclass(frozen=True, slots=True)
class GraphEdge:
    source: str
    target: str
    relation: str

    @property
    def key(self) -> tuple[str, str, str]:
        return self.source, self.target, self.relation


@dataclass(frozen=True, slots=True)
class GraphPath:
    nodes: tuple[str, ...]
    relations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class GraphWarning:
    code: str
    message: str
    object_id: str | None = None
    relation: str | None = None


@dataclass(frozen=True, slots=True)
class GraphResponse:
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    focus_id: str | None
    paths: tuple[GraphPath, ...]
    warnings: tuple[GraphWarning, ...]

    @classmethod
    def empty(cls) -> "GraphResponse":
        return cls((), (), None, (), ())

    @classmethod
    def from_dict(cls, payload: Any) -> "GraphResponse":
        if not isinstance(payload, dict):
            raise ValueError("Graph API response must be a JSON object")
        required = {"nodes", "edges", "focus_id", "paths", "warnings"}
        if not required.issubset(payload):
            missing = ", ".join(sorted(required.difference(payload)))
            raise ValueError(f"Graph API response is missing: {missing}")
        if not all(isinstance(payload[key], list) for key in ("nodes", "edges", "paths", "warnings")):
            raise ValueError("Graph API arrays are malformed")

        local_warnings: list[GraphWarning] = []
        nodes: list[GraphNode] = []
        node_ids: set[str] = set()
        for raw in payload["nodes"]:
            if not isinstance(raw, dict) or not raw.get("id") or not raw.get("type"):
                local_warnings.append(GraphWarning("MALFORMED_NODE", "Malformed node was omitted"))
                continue
            node_id = str(raw["id"])
            if node_id in node_ids:
                local_warnings.append(GraphWarning("DUPLICATE_OBJECT", f"Duplicate UI node {node_id} was omitted", node_id))
                continue
            node_type = str(raw["type"]).lower()
            if node_type not in KNOWN_NODE_TYPES:
                local_warnings.append(GraphWarning("UNKNOWN_NODE_TYPE", f"Unknown node type: {node_type}", node_id))
            metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
            nodes.append(GraphNode(
                id=node_id,
                type=node_type,
                label=str(raw.get("label") or node_id),
                metadata=dict(metadata),
                severity=str(raw.get("severity") or "INFO").upper(),
            ))
            node_ids.add(node_id)

        edges: list[GraphEdge] = []
        edge_keys: set[tuple[str, str, str]] = set()
        for raw in payload["edges"]:
            if not isinstance(raw, dict) or not raw.get("source") or not raw.get("target") or not raw.get("relation"):
                local_warnings.append(GraphWarning("MALFORMED_EDGE", "Malformed edge was omitted"))
                continue
            edge = GraphEdge(str(raw["source"]), str(raw["target"]), str(raw["relation"]).upper())
            if edge.source not in node_ids or edge.target not in node_ids:
                local_warnings.append(GraphWarning("ORPHAN_EDGE", f"Orphan edge {edge.relation} was omitted", relation=edge.relation))
                continue
            if edge.key in edge_keys:
                continue
            if edge.relation not in KNOWN_RELATIONS:
                local_warnings.append(GraphWarning("UNKNOWN_RELATION", f"Unknown relation: {edge.relation}", relation=edge.relation))
            edges.append(edge)
            edge_keys.add(edge.key)

        paths: list[GraphPath] = []
        for raw in payload["paths"]:
            if not isinstance(raw, dict):
                local_warnings.append(GraphWarning("MALFORMED_PATH", "Malformed path was omitted"))
                continue
            path_nodes = tuple(str(value) for value in raw.get("nodes", []) if str(value) in node_ids)
            relations = tuple(str(value).upper() for value in raw.get("relations", []))
            if len(path_nodes) < 2 or len(relations) != len(path_nodes) - 1:
                local_warnings.append(GraphWarning("MALFORMED_PATH", "Incomplete path was omitted"))
                continue
            paths.append(GraphPath(path_nodes, relations))

        warnings = [
            GraphWarning(
                str(raw.get("code") or "GRAPH_WARNING"),
                str(raw.get("message") or raw.get("code") or "Graph warning"),
                str(raw["object_id"]) if raw.get("object_id") is not None else None,
                str(raw["relation"]) if raw.get("relation") is not None else None,
            )
            for raw in payload["warnings"]
            if isinstance(raw, dict)
        ]
        warnings.extend(local_warnings)
        focus_id = str(payload["focus_id"]) if payload.get("focus_id") else None
        return cls(tuple(nodes), tuple(edges), focus_id, tuple(paths), tuple(warnings))

    @property
    def node_map(self) -> dict[str, GraphNode]:
        return {node.id: node for node in self.nodes}


@dataclass(frozen=True, slots=True)
class FilterResult:
    node_ids: frozenset[str]
    edge_keys: frozenset[tuple[str, str, str]]


class GraphPresenter:
    def __init__(self, response: GraphResponse | None = None):
        self.response = response or GraphResponse.empty()

    def set_response(self, response: GraphResponse) -> None:
        self.response = response

    @staticmethod
    def _search_text(node: GraphNode) -> str:
        return " ".join((
            node.id,
            node.type,
            node.label,
            json.dumps(node.metadata, ensure_ascii=False, sort_keys=True, default=str),
        )).lower()

    def filtered(
        self,
        *,
        node_type: str = "ALL",
        severity: str = "ALL",
        relation: str = "ALL",
        text: str = "",
    ) -> FilterResult:
        node_type = str(node_type or "ALL").lower()
        severity = str(severity or "ALL").upper()
        relation = str(relation or "ALL").upper()
        query = str(text or "").strip().lower()
        visible = {
            node.id for node in self.response.nodes
            if (node_type == "all" or node.type == node_type)
            and (severity == "ALL" or node.severity == severity)
            and (not query or query in self._search_text(node))
        }
        edges = {
            edge.key for edge in self.response.edges
            if edge.source in visible and edge.target in visible
            and (relation == "ALL" or edge.relation == relation)
        }
        if relation != "ALL":
            related_nodes = {value for edge in edges for value in edge[:2]}
            visible &= related_nodes
        return FilterResult(frozenset(visible), frozenset(edges))

    def search(self, text: str, visible_ids: set[str] | frozenset[str] | None = None) -> list[str]:
        query = str(text or "").strip().lower()
        if not query:
            return []
        allowed = set(visible_ids) if visible_ids is not None else None
        return [
            node.id for node in self.response.nodes
            if (allowed is None or node.id in allowed) and query in self._search_text(node)
        ][:100]

    def related(self, node_id: str) -> list[tuple[str, str]]:
        related = []
        for edge in self.response.edges:
            if edge.source == node_id:
                related.append((edge.relation, edge.target))
            elif edge.target == node_id:
                related.append((edge.relation, edge.source))
        return sorted(related)


class GraphLayoutEngine:
    """Deterministic, dependency-free layouts for bounded graph responses."""

    TYPE_ORDER = {
        "packet": 0, "flow": 1, "host": 2, "process": 3, "event": 4,
        "detection": 5, "alert": 6, "incident": 7, "case": 8, "evidence": 9,
    }

    @classmethod
    def positions(cls, response: GraphResponse, mode: str = "hierarchical") -> dict[str, tuple[float, float]]:
        mode = str(mode or "hierarchical").lower()
        if mode == "timeline":
            return cls._timeline(response)
        if mode == "flow-centric":
            return cls._type_columns(response, center_type="flow")
        if mode == "host-centric":
            return cls._type_columns(response, center_type="host")
        return cls._hierarchical(response)

    @staticmethod
    def _place_layers(layers: Mapping[int, list[str]]) -> dict[str, tuple[float, float]]:
        result: dict[str, tuple[float, float]] = {}
        for rank in sorted(layers):
            values = sorted(layers[rank])
            for index, node_id in enumerate(values):
                page, row = divmod(index, 24)
                result[node_id] = (rank * 250.0 + page * 205.0, row * 105.0)
        return result

    @classmethod
    def _hierarchical(cls, response: GraphResponse) -> dict[str, tuple[float, float]]:
        node_ids = {node.id for node in response.nodes}
        outgoing: dict[str, list[str]] = defaultdict(list)
        indegree = {node_id: 0 for node_id in node_ids}
        for edge in response.edges:
            outgoing[edge.source].append(edge.target)
            indegree[edge.target] = indegree.get(edge.target, 0) + 1
        roots = sorted(node for node, degree in indegree.items() if degree == 0)
        queue = deque((root, 0) for root in roots)
        rank = {root: 0 for root in roots}
        while queue:
            node, level = queue.popleft()
            for target in sorted(outgoing.get(node, ())):
                candidate = level + 1
                if candidate > rank.get(target, -1):
                    rank[target] = candidate
                    queue.append((target, candidate))
        for node in response.nodes:
            rank.setdefault(node.id, cls.TYPE_ORDER.get(node.type, 10))
        layers: dict[int, list[str]] = defaultdict(list)
        for node_id, value in rank.items():
            layers[value].append(node_id)
        return cls._place_layers(layers)

    @classmethod
    def _type_columns(cls, response: GraphResponse, center_type: str) -> dict[str, tuple[float, float]]:
        ordered_types = [center_type] + [
            value for value, _ in sorted(cls.TYPE_ORDER.items(), key=lambda item: item[1])
            if value != center_type
        ]
        type_rank = {value: index for index, value in enumerate(ordered_types)}
        layers: dict[int, list[str]] = defaultdict(list)
        for node in response.nodes:
            layers[type_rank.get(node.type, len(type_rank))].append(node.id)
        return cls._place_layers(layers)

    @staticmethod
    def _timeline(response: GraphResponse) -> dict[str, tuple[float, float]]:
        def timestamp(node: GraphNode) -> tuple[float, str]:
            for key in ("epoch", "created_at", "updated_at", "start_time", "last_seen", "timestamp"):
                value = node.metadata.get(key)
                try:
                    return float(value), node.id
                except (TypeError, ValueError):
                    continue
            return 0.0, node.id

        result = {}
        for index, node in enumerate(sorted(response.nodes, key=timestamp)):
            page, column = divmod(index, 20)
            result[node.id] = (column * 230.0, page * 125.0)
        return result


def navigation_action(node_type: str) -> str | None:
    return {
        "packet": "packet_inspector",
        "flow": "flow_investigation",
        "host": "host_explorer",
        "event": "event_investigation",
        "alert": "alert_investigation",
        "incident": "incident_investigation",
        "case": "case_manager",
    }.get(str(node_type).lower())