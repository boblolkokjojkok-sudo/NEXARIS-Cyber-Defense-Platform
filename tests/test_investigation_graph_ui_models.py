from __future__ import annotations

import time

import pytest

from app.ui.investigation_graph_models import GraphLayoutEngine, GraphPresenter, GraphResponse, navigation_action


def payload(size: int = 4):
    nodes = [
        {"id": f"event:{i}", "type": "event", "label": f"Event {i}", "metadata": {"index": i}, "severity": "HIGH"}
        for i in range(size)
    ]
    edges = [
        {"source": f"event:{i}", "target": f"event:{i + 1}", "relation": "EVENT_ALERT"}
        for i in range(size - 1)
    ]
    return {"nodes": nodes, "edges": edges, "focus_id": "event:0", "paths": [], "warnings": []}


def test_response_filters_duplicates_and_orphans():
    raw = payload(2)
    raw["nodes"].append(dict(raw["nodes"][0]))
    raw["edges"].append(dict(raw["edges"][0]))
    raw["edges"].append({"source": "missing", "target": "event:0", "relation": "FLOW_EVENT"})
    response = GraphResponse.from_dict(raw)
    assert len(response.nodes) == 2
    assert len(response.edges) == 1
    assert {warning.code for warning in response.warnings} == {"DUPLICATE_OBJECT", "ORPHAN_EDGE"}


def test_empty_and_invalid_contract():
    response = GraphResponse.from_dict({"nodes": [], "edges": [], "focus_id": None, "paths": [], "warnings": []})
    assert response == GraphResponse.empty()
    with pytest.raises(ValueError):
        GraphResponse.from_dict({"nodes": []})


def test_unknown_node_and_missing_metadata_are_safe():
    raw = payload(1)
    raw["nodes"][0] = {"id": "future:1", "type": "future", "label": "", "metadata": None}
    response = GraphResponse.from_dict(raw)
    assert response.nodes[0].metadata == {}
    assert response.nodes[0].label == "future:1"
    assert response.warnings[0].code == "UNKNOWN_NODE_TYPE"


def test_presenter_search_filters_and_related():
    raw = payload(3)
    raw["nodes"][1]["metadata"]["ip"] = "10.0.0.5"
    response = GraphResponse.from_dict(raw)
    presenter = GraphPresenter(response)
    assert presenter.search("10.0.0.5") == ["event:1"]
    assert presenter.filtered(node_type="event", severity="HIGH").node_ids == {"event:0", "event:1", "event:2"}
    assert presenter.related("event:1") == [("EVENT_ALERT", "event:0"), ("EVENT_ALERT", "event:2")]


@pytest.mark.parametrize("size", [10, 50, 100, 250, 500])
def test_layout_is_deterministic_and_bounded(size):
    response = GraphResponse.from_dict(payload(size))
    started = time.perf_counter()
    first = GraphLayoutEngine.positions(response, "hierarchical")
    second = GraphLayoutEngine.positions(response, "hierarchical")
    assert first == second
    assert len(first) == size
    assert time.perf_counter() - started < 2.0


def test_navigation_contract():
    assert navigation_action("packet") == "packet_inspector"
    assert navigation_action("case") == "case_manager"
    assert navigation_action("evidence") is None
