"""Read-only Investigation Graph projection over existing NEXARIS objects.

This module owns no telemetry and makes no security decisions. It projects
bounded snapshots from existing engines into a deterministic graph contract.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
import logging
from typing import Any, Iterable, Mapping

import alert_manager
import case_manager
import event_intelligence
import flow_engine
import host_intelligence
import incident_manager
import packet_store
import process_intelligence
from core.contracts import normalize_severity
from core.object_refs import ObjectReference, parse_node_id
from security import detection_pipeline


LOGGER = logging.getLogger(__name__)

DEFAULT_DEPTH = 3
MAX_DEPTH = 6
MAX_SOURCE_ITEMS = 1000
MAX_NODES = 1000
MAX_EDGES = 3000
MAX_PATHS = 100
MAX_WARNINGS = 200

FOCUS_PARAMETERS = (
    "packet_id",
    "flow_id",
    "host_id",
    "process_id",
    "event_id",
    "detection_id",
    "alert_id",
    "incident_id",
    "case_id",
    "evidence_id",
)


@dataclass(slots=True)
class GraphSources:
    packets: list[dict[str, Any]] = field(default_factory=list)
    flows: list[dict[str, Any]] = field(default_factory=list)
    hosts: list[dict[str, Any]] = field(default_factory=list)
    processes: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    detections: list[dict[str, Any]] = field(default_factory=list)
    alerts: list[dict[str, Any]] = field(default_factory=list)
    incidents: list[dict[str, Any]] = field(default_factory=list)
    cases: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class GraphWarning:
    code: str
    message: str
    object_id: str | None = None
    relation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "object_id": self.object_id,
            "relation": self.relation,
        }


def load_sources(limit: int = MAX_SOURCE_ITEMS) -> GraphSources:
    """Load bounded read-only snapshots from existing subsystem owners."""
    limit = max(1, min(int(limit), MAX_SOURCE_ITEMS))
    event_data = event_intelligence.snapshot(min(limit, 500))
    detection_data = detection_pipeline.snapshot(min(limit, 500))
    return GraphSources(
        packets=packet_store.list_packets(limit=limit),
        flows=flow_engine.snapshot(limit=limit),
        hosts=host_intelligence.snapshot()[:limit],
        processes=process_intelligence.snapshot()[:limit],
        events=list(event_data.get("events", []))[:limit],
        detections=list(detection_data.get("history", []))[:limit],
        alerts=alert_manager.snapshot()[:limit],
        incidents=incident_manager.snapshot()[:limit],
        cases=case_manager.snapshot(limit=min(limit, 500)),
    )


class _Projector:
    def __init__(self, max_nodes: int, max_edges: int):
        self.max_nodes = max(1, int(max_nodes))
        self.max_edges = max(1, int(max_edges))
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[tuple[str, str, str], dict[str, str]] = {}
        self.warnings: dict[tuple, GraphWarning] = {}

    def warn(self, code: str, message: str, object_id: str | None = None, relation: str | None = None) -> None:
        warning = GraphWarning(code, message, object_id, relation)
        key = (warning.code, warning.message, warning.object_id, warning.relation)
        if len(self.warnings) < MAX_WARNINGS:
            self.warnings.setdefault(key, warning)

    def add_node(self, reference: ObjectReference, severity: str = "INFO") -> str | None:
        node = reference.to_node(normalize_severity(severity))
        node_id = node["id"]
        if node_id in self.nodes:
            if self.nodes[node_id] != node:
                self.warn("DUPLICATE_OBJECT", f"Duplicate object {node_id} was de-duplicated", node_id)
            return node_id
        if len(self.nodes) >= self.max_nodes:
            self.warn("GRAPH_TRUNCATED", f"Node limit {self.max_nodes} reached")
            return None
        self.nodes[node_id] = node
        return node_id

    def add_edge(self, source: str, target: str, relation: str) -> None:
        relation = str(relation).upper()
        if source not in self.nodes or target not in self.nodes:
            self.warn(
                "UNSUPPORTED_RELATION",
                f"Skipped relation {relation}: source or target is unavailable",
                source if source in self.nodes else target,
                relation,
            )
            return
        key = (source, target, relation)
        if key in self.edges:
            return
        if len(self.edges) >= self.max_edges:
            self.warn("GRAPH_TRUNCATED", f"Edge limit {self.max_edges} reached")
            return
        self.edges[key] = {"source": source, "target": target, "relation": relation}


def _metadata(row: Mapping[str, Any], *excluded: str) -> dict[str, Any]:
    blocked = set(excluded)
    return {key: value for key, value in row.items() if key not in blocked}


def _object_id(row: Mapping[str, Any], key: str) -> str | None:
    value = row.get(key)
    return str(value) if value not in (None, "") else None


def _focus_from_parameters(focus_id: str | None, parameters: Mapping[str, Any], projector: _Projector) -> str | None:
    supplied = [(name, parameters.get(name)) for name in FOCUS_PARAMETERS if parameters.get(name) not in (None, "")]
    if focus_id and supplied:
        projector.warn("MULTIPLE_FOCUS_FILTERS", "focus_id takes precedence over object filters")
    if focus_id:
        try:
            object_type, object_id = parse_node_id(focus_id)
        except ValueError as error:
            projector.warn("INVALID_FOCUS_ID", str(error), str(focus_id))
            return None
        return f"{object_type}:{object_id}"
    if not supplied:
        return None
    if len(supplied) > 1:
        projector.warn("MULTIPLE_FOCUS_FILTERS", f"Using {supplied[0][0]}; additional focus filters were ignored")
    name, value = supplied[0]
    return f"{name[:-3]}:{value}"


def _missing_code(node_id: str) -> str:
    object_type = node_id.split(":", 1)[0].upper()
    return f"MISSING_{object_type}"


def _index(rows: Iterable[Mapping[str, Any]], key: str) -> dict[str, Mapping[str, Any]]:
    return {
        str(row[key]): row
        for row in rows
        if row.get(key) not in (None, "")
    }


def _add_nodes(projector: _Projector, sources: GraphSources) -> dict[str, dict[str, str]]:
    indexes: dict[str, dict[str, str]] = defaultdict(dict)

    for row in sources.packets:
        object_id = _object_id(row, "packet_id")
        if not object_id:
            projector.warn("INCOMPLETE_OBJECT", "Packet has no packet_id")
            continue
        ref = ObjectReference("packet", object_id, f"Packet #{object_id}", _metadata(row, "raw_hex"))
        node = projector.add_node(ref)
        if node:
            indexes["packet"][object_id] = node

    for row in sources.flows:
        object_id = _object_id(row, "flow_id")
        if not object_id:
            projector.warn("INCOMPLETE_OBJECT", "Flow has no flow_id")
            continue
        label = (
            f"{row.get('src_ip', '—')}:{row.get('src_port', '—')} ↔ "
            f"{row.get('dst_ip', '—')}:{row.get('dst_port', '—')}"
        )
        node = projector.add_node(ObjectReference("flow", object_id, label, row))
        if node:
            indexes["flow"][object_id] = node

    for row in sources.hosts:
        object_id = _object_id(row, "host_id")
        if not object_id:
            projector.warn("INCOMPLETE_OBJECT", "Host has no host_id")
            continue
        node = projector.add_node(ObjectReference("host", object_id, str(row.get("ip") or object_id), row))
        if node:
            indexes["host"][object_id] = node
            if row.get("ip"):
                indexes["host_by_ip"][str(row["ip"])] = node

    for row in sources.processes:
        object_id = _object_id(row, "process_id")
        if not object_id:
            projector.warn("MISSING_PROCESS", f"Process PID {row.get('pid', 'UNKNOWN')} has no stable process_id")
            continue
        label = f"{row.get('process_name') or 'UNKNOWN'} [{row.get('pid', '—')}]"
        node = projector.add_node(ObjectReference("process", object_id, label, row))
        if node:
            indexes["process"][object_id] = node

    for row in sources.events:
        object_id = _object_id(row, "event_id")
        if not object_id:
            projector.warn("MISSING_EVENT", "Security event has no event_id")
            continue
        node = projector.add_node(
            ObjectReference("event", object_id, str(row.get("event_type") or object_id), row),
            str(row.get("severity") or "INFO"),
        )
        if node:
            indexes["event"][object_id] = node

    for row in sources.detections:
        object_id = _object_id(row, "detection_id")
        if not object_id:
            projector.warn("INCOMPLETE_OBJECT", "Detection history item has no detection_id")
            continue
        label = str(row.get("rule_id") or row.get("kind") or object_id)
        node = projector.add_node(
            ObjectReference("detection", object_id, label, row),
            str(row.get("severity") or "INFO"),
        )
        if node:
            indexes["detection"][object_id] = node

    for row in sources.alerts:
        object_id = _object_id(row, "alert_id")
        if not object_id:
            projector.warn("MISSING_ALERT", "Alert has no alert_id")
            continue
        node = projector.add_node(
            ObjectReference("alert", object_id, str(row.get("event_type") or object_id), row),
            str(row.get("severity") or "INFO"),
        )
        if node:
            indexes["alert"][object_id] = node

    for row in sources.incidents:
        object_id = _object_id(row, "incident_id")
        if not object_id:
            projector.warn("MISSING_INCIDENT", "Incident has no incident_id")
            continue
        node = projector.add_node(
            ObjectReference("incident", object_id, str(row.get("title") or object_id), row),
            str(row.get("severity") or "INFO"),
        )
        if node:
            indexes["incident"][object_id] = node

    for row in sources.cases:
        object_id = _object_id(row, "case_id")
        if not object_id:
            projector.warn("MISSING_CASE", "Case has no case_id")
            continue
        node = projector.add_node(
            ObjectReference("case", object_id, str(row.get("title") or object_id), _metadata(row, "evidence")),
            str(row.get("priority") or "INFO"),
        )
        if node:
            indexes["case"][object_id] = node
        for evidence in row.get("evidence") or []:
            evidence_id = _object_id(evidence, "evidence_id")
            if not evidence_id:
                projector.warn("MISSING_EVIDENCE", f"Case {object_id} contains evidence without evidence_id", node)
                continue
            evidence_label = str(evidence.get("label") or f"{evidence.get('kind', 'evidence')}:{evidence.get('ref_id', '—')}")
            evidence_node = projector.add_node(ObjectReference("evidence", evidence_id, evidence_label, evidence))
            if evidence_node:
                indexes["evidence"][evidence_id] = evidence_node
                indexes["evidence_case"][evidence_id] = node or ""
    return indexes


def _link(projector: _Projector, sources: GraphSources, indexes: Mapping[str, Mapping[str, str]]) -> None:
    for packet in sources.packets:
        packet_id = _object_id(packet, "packet_id")
        source = indexes["packet"].get(packet_id or "")
        flow_id = _object_id(packet, "flow_id")
        if source and flow_id:
            target = indexes["flow"].get(flow_id)
            if target:
                projector.add_edge(source, target, "BELONGS_TO_FLOW")
            else:
                projector.warn("MISSING_FLOW", f"Packet {packet_id} references unavailable flow {flow_id}", source, "BELONGS_TO_FLOW")

    for flow in sources.flows:
        flow_id = _object_id(flow, "flow_id")
        source = indexes["flow"].get(flow_id or "")
        if not source:
            continue
        for field, relation in (("src_ip", "SOURCE_HOST"), ("dst_ip", "DESTINATION_HOST")):
            ip = flow.get(field)
            if not ip:
                continue
            target = indexes["host_by_ip"].get(str(ip))
            if target:
                projector.add_edge(source, target, relation)
            else:
                projector.warn("MISSING_HOST", f"Flow {flow_id} endpoint {ip} is absent from host inventory", source, relation)
        process_id = _object_id(flow, "process_id")
        if process_id:
            target = indexes["process"].get(process_id)
            if target:
                projector.add_edge(source, target, "OWNED_BY_PROCESS")
            else:
                projector.warn("MISSING_PROCESS", f"Flow {flow_id} references unavailable process {process_id}", source, "OWNED_BY_PROCESS")

    for process in sources.processes:
        process_id = _object_id(process, "process_id")
        target = indexes["process"].get(process_id or "")
        local_ip = process.get("local_ip")
        if not target or not local_ip:
            if target:
                projector.warn("MISSING_HOST", f"Process {process_id} has no confirmed local host", target, "HOST_PROCESS")
            continue
        source = indexes["host_by_ip"].get(str(local_ip))
        if source:
            projector.add_edge(source, target, "HOST_PROCESS")
        else:
            projector.warn("MISSING_HOST", f"Process {process_id} local host {local_ip} is unavailable", target, "HOST_PROCESS")

    event_by_id = _index(sources.events, "event_id")
    for event in sources.events:
        event_id = _object_id(event, "event_id")
        target = indexes["event"].get(event_id or "")
        flow_id = _object_id(event, "flow_id")
        if target and flow_id:
            source = indexes["flow"].get(flow_id)
            if source:
                projector.add_edge(source, target, "FLOW_EVENT")
            else:
                projector.warn("MISSING_FLOW", f"Event {event_id} references unavailable flow {flow_id}", target, "FLOW_EVENT")
        detection_id = _object_id(event, "detection_id")
        if target and detection_id:
            detection_node = indexes["detection"].get(detection_id)
            if detection_node:
                projector.add_edge(target, detection_node, "EVENT_DETECTION")
            else:
                projector.warn(
                    "MISSING_DETECTION",
                    f"Event {event_id} references unavailable detection {detection_id}",
                    target,
                    "EVENT_DETECTION",
                )

    for detection in sources.detections:
        detection_id = _object_id(detection, "detection_id")
        target = indexes["detection"].get(detection_id or "")
        if not target:
            continue
        event_id = _object_id(detection, "event_id")
        if event_id:
            source = indexes["event"].get(event_id)
            if source:
                projector.add_edge(source, target, "EVENT_DETECTION")
            else:
                projector.warn("MISSING_EVENT", f"Detection {detection_id} references unavailable event {event_id}", target, "EVENT_DETECTION")
        else:
            projector.warn("MISSING_EVENT", f"Detection {detection_id} has no event_id", target, "EVENT_DETECTION")
        flow_id = _object_id(detection, "flow_id")
        if event_id and flow_id and event_id in event_by_id:
            event_node = indexes["event"].get(event_id)
            flow_node = indexes["flow"].get(flow_id)
            if event_node and flow_node:
                projector.add_edge(flow_node, event_node, "FLOW_EVENT")

    for alert in sources.alerts:
        alert_id = _object_id(alert, "alert_id")
        target = indexes["alert"].get(alert_id or "")
        related_ids = list(alert.get("related_event_ids") or [])
        if alert.get("related_event_id"):
            related_ids.append(alert["related_event_id"])
        related_ids = list(dict.fromkeys(str(value) for value in related_ids if value not in (None, "")))
        if target and not related_ids:
            projector.warn("MISSING_EVENT", f"Alert {alert_id} has no related_event_id", target, "EVENT_ALERT")
        for event_id in related_ids:
            source = indexes["event"].get(event_id)
            if source and target:
                projector.add_edge(source, target, "EVENT_ALERT")
            elif target:
                projector.warn("MISSING_EVENT", f"Alert {alert_id} references unavailable event {event_id}", target, "EVENT_ALERT")

    for incident in sources.incidents:
        incident_id = _object_id(incident, "incident_id")
        target = indexes["incident"].get(incident_id or "")
        for alert_id in dict.fromkeys(str(value) for value in (incident.get("alert_ids") or [])):
            source = indexes["alert"].get(alert_id)
            if source and target:
                projector.add_edge(source, target, "ALERT_INCIDENT")
            elif target:
                projector.warn("MISSING_ALERT", f"Incident {incident_id} references unavailable alert {alert_id}", target, "ALERT_INCIDENT")

    for case in sources.cases:
        case_id = _object_id(case, "case_id")
        target = indexes["case"].get(case_id or "")
        incident_id = _object_id(case, "incident_id")
        if target and incident_id:
            source = indexes["incident"].get(incident_id)
            if source:
                projector.add_edge(source, target, "INCIDENT_CASE")
            else:
                projector.warn("MISSING_INCIDENT", f"Case {case_id} references unavailable incident {incident_id}", target, "INCIDENT_CASE")
        for evidence in case.get("evidence") or []:
            evidence_id = _object_id(evidence, "evidence_id")
            evidence_node = indexes["evidence"].get(evidence_id or "")
            if target and evidence_node:
                projector.add_edge(target, evidence_node, "CASE_EVIDENCE")


def _focused_ids(nodes: Mapping[str, Any], edges: Iterable[Mapping[str, str]], focus_id: str, depth: int) -> set[str]:
    adjacency: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        adjacency[edge["source"]].add(edge["target"])
        adjacency[edge["target"]].add(edge["source"])
    selected = {focus_id}
    queue = deque([(focus_id, 0)])
    while queue:
        node, level = queue.popleft()
        if level >= depth:
            continue
        for neighbor in sorted(adjacency.get(node, ())):
            if neighbor in nodes and neighbor not in selected:
                selected.add(neighbor)
                queue.append((neighbor, level + 1))
    return selected


def _paths(node_ids: set[str], edges: list[dict[str, str]], focus_id: str | None) -> list[dict[str, Any]]:
    adjacency: dict[str, list[tuple[str, str]]] = defaultdict(list)
    indegree = {node_id: 0 for node_id in node_ids}
    for edge in edges:
        adjacency[edge["source"]].append((edge["target"], edge["relation"]))
        indegree[edge["target"]] = indegree.get(edge["target"], 0) + 1
    roots = sorted(node for node, degree in indegree.items() if degree == 0)
    output: list[dict[str, Any]] = []

    def visit(node: str, path_nodes: list[str], relations: list[str]) -> None:
        if len(output) >= MAX_PATHS:
            return
        children = sorted(adjacency.get(node, ()))
        usable = [(target, relation) for target, relation in children if target not in path_nodes]
        if len(path_nodes) >= 8 or not usable:
            if len(path_nodes) > 1 and (focus_id is None or focus_id in path_nodes):
                output.append({"nodes": list(path_nodes), "relations": list(relations)})
            return
        for target, relation in usable:
            if len(output) >= MAX_PATHS:
                break
            visit(target, [*path_nodes, target], [*relations, relation])

    for root in roots:
        visit(root, [root], [])
        if len(output) >= MAX_PATHS:
            break
    return output


def project_graph(
    sources: GraphSources,
    *,
    focus_id: str | None = None,
    depth: int = DEFAULT_DEPTH,
    max_nodes: int = MAX_NODES,
    max_edges: int = MAX_EDGES,
    **focus_parameters: Any,
) -> dict[str, Any]:
    """Project supplied snapshots into the stable Investigation Graph contract."""
    depth = max(0, min(int(depth), MAX_DEPTH))
    projector = _Projector(max_nodes, max_edges)
    canonical_focus = _focus_from_parameters(focus_id, focus_parameters, projector)
    invalid_focus = bool(focus_id) and canonical_focus is None
    indexes = _add_nodes(projector, sources)
    _link(projector, sources, indexes)

    nodes = projector.nodes
    edges = list(projector.edges.values())
    if invalid_focus:
        selected_ids: set[str] = set()
    elif canonical_focus and canonical_focus not in nodes:
        projector.warn(
            _missing_code(canonical_focus),
            f"Focus object {canonical_focus} was not found",
            canonical_focus,
        )
        selected_ids: set[str] = set()
    elif canonical_focus:
        selected_ids = _focused_ids(nodes, edges, canonical_focus, depth)
    else:
        selected_ids = set(nodes)

    selected_nodes = [nodes[node_id] for node_id in sorted(selected_ids)]
    selected_edges = sorted(
        (
            edge for edge in edges
            if edge["source"] in selected_ids and edge["target"] in selected_ids
        ),
        key=lambda edge: (edge["source"], edge["target"], edge["relation"]),
    )
    warnings = [
        warning.to_dict()
        for warning in sorted(
            projector.warnings.values(),
            key=lambda item: (item.code, item.object_id or "", item.relation or "", item.message),
        )
        if not canonical_focus or warning.object_id in (None, canonical_focus) or warning.object_id in selected_ids
    ]
    return {
        "nodes": selected_nodes,
        "edges": selected_edges,
        "focus_id": canonical_focus,
        "paths": _paths(selected_ids, selected_edges, canonical_focus),
        "warnings": warnings,
    }


def build_graph(
    *,
    focus_id: str | None = None,
    depth: int = DEFAULT_DEPTH,
    packet_id: Any = None,
    flow_id: Any = None,
    host_id: Any = None,
    process_id: Any = None,
    event_id: Any = None,
    detection_id: Any = None,
    alert_id: Any = None,
    incident_id: Any = None,
    case_id: Any = None,
    evidence_id: Any = None,
) -> dict[str, Any]:
    """Load current snapshots and return a read-only graph projection."""
    try:
        sources = load_sources()
        return project_graph(
            sources,
            focus_id=focus_id,
            depth=depth,
            packet_id=packet_id,
            flow_id=flow_id,
            host_id=host_id,
            process_id=process_id,
            event_id=event_id,
            detection_id=detection_id,
            alert_id=alert_id,
            incident_id=incident_id,
            case_id=case_id,
            evidence_id=evidence_id,
        )
    except (TypeError, ValueError):
        raise
    except Exception as error:
        LOGGER.exception("Investigation Graph source failure")
        return {
            "nodes": [],
            "edges": [],
            "focus_id": focus_id,
            "paths": [],
            "warnings": [GraphWarning("GRAPH_SOURCE_ERROR", str(error), focus_id).to_dict()],
        }