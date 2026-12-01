from __future__ import annotations

import copy

import pytest

from investigation_graph import GraphSources, project_graph


def graph_sources() -> GraphSources:
    return GraphSources(
        packets=[{
            "packet_id": 1,
            "flow_id": "flow-1",
            "protocol": "TCP",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "raw_hex": "must-not-be-projected",
        }],
        flows=[{
            "flow_id": "flow-1",
            "src_ip": "10.0.0.1",
            "src_port": 50000,
            "dst_ip": "10.0.0.2",
            "dst_port": 443,
            "protocol": "TCP",
            "process_id": "local:process-1",
        }],
        hosts=[
            {"host_id": "host-1", "ip": "10.0.0.1"},
            {"host_id": "host-2", "ip": "10.0.0.2"},
        ],
        processes=[{
            "process_id": "local:process-1",
            "pid": 1234,
            "process_name": "python.exe",
            "local_ip": "10.0.0.1",
        }],
        events=[{
            "event_id": "event-1",
            "event_type": "RULE_INDICATOR",
            "severity": "MEDIUM",
            "flow_id": "flow-1",
            "detection_id": "detection-1",
        }],
        detections=[{
            "detection_id": "detection-1",
            "event_id": "event-1",
            "flow_id": "flow-1",
            "rule_id": "RULE_TEST",
            "severity": "MEDIUM",
        }],
        alerts=[{
            "alert_id": "alert-1",
            "event_type": "RULE_INDICATOR",
            "severity": "HIGH",
            "related_event_id": "event-1",
            "related_event_ids": ["event-1"],
        }],
        incidents=[{
            "incident_id": "incident-1",
            "title": "Test incident",
            "severity": "HIGH",
            "alert_ids": ["alert-1"],
        }],
        cases=[{
            "case_id": "CASE-1",
            "title": "Test case",
            "priority": "CRITICAL",
            "incident_id": "incident-1",
            "evidence": [{
                "evidence_id": "EVD-1",
                "case_id": "CASE-1",
                "kind": "flow",
                "ref_id": "flow-1",
            }],
        }],
    )


def edge_set(graph):
    return {(row["source"], row["target"], row["relation"]) for row in graph["edges"]}


def warning_codes(graph):
    return {row["code"] for row in graph["warnings"]}


def test_complete_confirmed_relations_and_severity():
    graph = project_graph(graph_sources())
    edges = edge_set(graph)
    assert ("packet:1", "flow:flow-1", "BELONGS_TO_FLOW") in edges
    assert ("flow:flow-1", "host:host-1", "SOURCE_HOST") in edges
    assert ("flow:flow-1", "event:event-1", "FLOW_EVENT") in edges
    assert ("event:event-1", "detection:detection-1", "EVENT_DETECTION") in edges
    assert ("event:event-1", "alert:alert-1", "EVENT_ALERT") in edges
    assert ("alert:alert-1", "incident:incident-1", "ALERT_INCIDENT") in edges
    assert ("incident:incident-1", "case:CASE-1", "INCIDENT_CASE") in edges
    assert ("case:CASE-1", "evidence:EVD-1", "CASE_EVIDENCE") in edges
    assert ("host:host-1", "process:local:process-1", "HOST_PROCESS") in edges
    assert ("flow:flow-1", "process:local:process-1", "OWNED_BY_PROCESS") in edges
    nodes = {row["id"]: row for row in graph["nodes"]}
    assert nodes["event:event-1"]["severity"] == "MEDIUM"
    assert nodes["case:CASE-1"]["severity"] == "CRITICAL"
    assert "raw_hex" not in nodes["packet:1"]["metadata"]


def test_event_alert_uses_exact_related_event_id():
    sources = graph_sources()
    sources.alerts[0]["source_ip"] = "203.0.113.50"
    sources.alerts[0]["destination_ip"] = "203.0.113.60"
    graph = project_graph(sources)
    assert ("event:event-1", "alert:alert-1", "EVENT_ALERT") in edge_set(graph)


def test_focus_depth_and_meaningful_paths():
    graph = project_graph(graph_sources(), event_id="event-1", depth=3)
    assert graph["focus_id"] == "event:event-1"
    assert any(
        path["nodes"][:3] == ["packet:1", "flow:flow-1", "event:event-1"]
        and "alert:alert-1" in path["nodes"]
        for path in graph["paths"]
    )
    assert all("event:event-1" in path["nodes"] for path in graph["paths"])


def test_empty_graph():
    graph = project_graph(GraphSources())
    assert graph == {"nodes": [], "edges": [], "focus_id": None, "paths": [], "warnings": []}


@pytest.mark.parametrize(
    ("focus_parameter", "value", "code"),
    [
        ("event_id", "missing", "MISSING_EVENT"),
        ("alert_id", "missing", "MISSING_ALERT"),
        ("incident_id", "missing", "MISSING_INCIDENT"),
        ("case_id", "missing", "MISSING_CASE"),
        ("process_id", "missing", "MISSING_PROCESS"),
    ],
)
def test_unknown_focus_objects(focus_parameter, value, code):
    graph = project_graph(graph_sources(), **{focus_parameter: value})
    assert graph["nodes"] == []
    assert graph["edges"] == []
    assert graph["focus_id"] == f"{focus_parameter[:-3]}:{value}"
    assert code in warning_codes(graph)


def test_missing_relations_create_warnings_without_orphan_edges():
    sources = graph_sources()
    sources.events = []
    sources.alerts[0]["related_event_id"] = "event-missing"
    sources.alerts[0]["related_event_ids"] = []
    sources.incidents[0]["alert_ids"] = ["alert-missing"]
    sources.cases[0]["incident_id"] = "incident-missing"
    sources.flows[0]["process_id"] = "process-missing"
    graph = project_graph(sources)
    assert {"MISSING_EVENT", "MISSING_ALERT", "MISSING_INCIDENT", "MISSING_PROCESS"} <= warning_codes(graph)
    node_ids = {row["id"] for row in graph["nodes"]}
    assert all(edge["source"] in node_ids and edge["target"] in node_ids for edge in graph["edges"])


def test_process_without_stable_id_is_not_invented():
    sources = graph_sources()
    sources.processes = [{"pid": 999, "process_name": "legacy.exe", "local_ip": "10.0.0.1"}]
    sources.flows[0]["process_id"] = None
    graph = project_graph(sources)
    assert not any(node["type"] == "process" for node in graph["nodes"])
    assert "MISSING_PROCESS" in warning_codes(graph)


def test_duplicate_nodes_and_edges_are_deduplicated():
    sources = graph_sources()
    duplicate = copy.deepcopy(sources.events[0])
    duplicate["severity"] = "LOW"
    sources.events.append(duplicate)
    sources.alerts[0]["related_event_ids"] = ["event-1", "event-1"]
    graph = project_graph(sources)
    assert [node["id"] for node in graph["nodes"]].count("event:event-1") == 1
    assert list(edge_set(graph)).count(("event:event-1", "alert:alert-1", "EVENT_ALERT")) == 1
    assert "DUPLICATE_OBJECT" in warning_codes(graph)


def test_invalid_focus_id():
    graph = project_graph(graph_sources(), focus_id="not-a-node-id")
    assert graph["focus_id"] is None
    assert graph["nodes"] == []
    assert graph["edges"] == []
    assert "INVALID_FOCUS_ID" in warning_codes(graph)


def test_stable_deterministic_projection():
    first = project_graph(graph_sources())
    second = project_graph(graph_sources())
    assert first == second
    assert len(first["nodes"]) == len({node["id"] for node in first["nodes"]})
    assert len(first["edges"]) == len(edge_set(first))


def test_large_graph_is_bounded_and_has_no_orphan_edges():
    sources = GraphSources(hosts=[
        {"host_id": f"host-{index:04d}", "ip": f"10.20.{index // 250}.{index % 250 + 1}"}
        for index in range(1200)
    ])
    graph = project_graph(sources, max_nodes=100, max_edges=100)
    assert len(graph["nodes"]) == 100
    assert "GRAPH_TRUNCATED" in warning_codes(graph)
    node_ids = {row["id"] for row in graph["nodes"]}
    assert all(edge["source"] in node_ids and edge["target"] in node_ids for edge in graph["edges"])