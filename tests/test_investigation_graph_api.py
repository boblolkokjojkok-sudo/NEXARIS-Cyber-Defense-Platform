from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

import pytest

import api_server
import investigation_graph
from tests.test_investigation_graph import graph_sources


@pytest.fixture
def graph_api(monkeypatch, tmp_path):
    monkeypatch.setattr(investigation_graph, "load_sources", lambda limit=1000: graph_sources())
    monkeypatch.setattr(api_server.audit_log, "record", lambda *args, **kwargs: None)
    assert api_server.start("127.0.0.1", 0)
    port = api_server._SERVER.server_address[1]
    yield f"http://127.0.0.1:{port}"
    api_server.stop()


def get_json(base, parameters=None):
    query = urllib.parse.urlencode(parameters or {})
    url = base + "/api/v1/investigation/graph" + (f"?{query}" if query else "")
    with urllib.request.urlopen(url, timeout=3) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def assert_contract(data):
    assert set(data) == {"nodes", "edges", "focus_id", "paths", "warnings"}
    assert isinstance(data["nodes"], list)
    assert isinstance(data["edges"], list)
    assert isinstance(data["paths"], list)
    assert isinstance(data["warnings"], list)


def test_graph_api_snapshot(graph_api):
    status, data = get_json(graph_api)
    assert status == 200
    assert_contract(data)
    assert data["nodes"]
    assert data["edges"]


@pytest.mark.parametrize(
    ("parameter", "value", "focus_id"),
    [
        ("event_id", "event-1", "event:event-1"),
        ("alert_id", "alert-1", "alert:alert-1"),
        ("incident_id", "incident-1", "incident:incident-1"),
        ("flow_id", "flow-1", "flow:flow-1"),
        ("host_id", "host-1", "host:host-1"),
        ("process_id", "local:process-1", "process:local:process-1"),
        ("case_id", "CASE-1", "case:CASE-1"),
        ("packet_id", "1", "packet:1"),
    ],
)
def test_graph_api_focus_filters(graph_api, parameter, value, focus_id):
    status, data = get_json(graph_api, {parameter: value, "depth": 3})
    assert status == 200
    assert_contract(data)
    assert data["focus_id"] == focus_id
    assert focus_id in {node["id"] for node in data["nodes"]}
    node_ids = {node["id"] for node in data["nodes"]}
    assert all(edge["source"] in node_ids and edge["target"] in node_ids for edge in data["edges"])


def test_graph_api_unknown_object(graph_api):
    status, data = get_json(graph_api, {"event_id": "unknown"})
    assert status == 200
    assert data["nodes"] == []
    assert data["focus_id"] == "event:unknown"
    assert any(warning["code"] == "MISSING_EVENT" for warning in data["warnings"])


def test_graph_api_invalid_focus_id(graph_api):
    status, data = get_json(graph_api, {"focus_id": "invalid"})
    assert status == 200
    assert data["nodes"] == []
    assert data["edges"] == []
    assert any(warning["code"] == "INVALID_FOCUS_ID" for warning in data["warnings"])


def test_graph_api_invalid_depth_is_400(graph_api):
    with pytest.raises(urllib.error.HTTPError) as error:
        get_json(graph_api, {"depth": "invalid"})
    assert error.value.code == 400
    body = json.loads(error.value.read().decode("utf-8"))
    assert "error" in body