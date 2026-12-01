from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

import pytest

import api_server
import investigation_graph
from tests.test_investigation_timeline import timeline_sources


@pytest.fixture
def timeline_api(monkeypatch):
    monkeypatch.setattr(investigation_graph, "load_sources", timeline_sources)
    monkeypatch.setattr(api_server.audit_log, "record", lambda *args, **kwargs: None)
    assert api_server.start("127.0.0.1", 0)
    yield f"http://127.0.0.1:{api_server._SERVER.server_address[1]}"
    api_server.stop()


def get(base, params=None):
    query = urllib.parse.urlencode(params or {})
    with urllib.request.urlopen(base + "/api/v1/investigation/timeline" + (f"?{query}" if query else ""), timeout=3) as response:
        return response.status, json.loads(response.read())


def test_api_contract_and_default_limits(timeline_api):
    status, payload = get(timeline_api)
    assert status == 200
    assert set(payload) == {"events", "focus_id", "range", "pagination", "warnings"}
    assert payload["pagination"]["limit"] == 100
    assert payload["events"]


@pytest.mark.parametrize(("name", "value", "expected"), [
    ("packet_id", "1", "packet:1"), ("flow_id", "flow-1", "flow:flow-1"),
    ("host_id", "host-1", "host:host-1"), ("process_id", "local:process-1", "process:local:process-1"),
    ("event_id", "event-1", "event:event-1"), ("detection_id", "detection-1", "detection:detection-1"),
    ("alert_id", "alert-1", "alert:alert-1"), ("incident_id", "incident-1", "incident:incident-1"),
    ("case_id", "CASE-1", "case:CASE-1"), ("evidence_id", "EVD-1", "evidence:EVD-1"),
])
def test_api_exact_object_filters(timeline_api, name, value, expected):
    _, payload = get(timeline_api, {name: value})
    assert [item["object_id"] for item in payload["events"]] == [expected]


def test_api_focus_and_pagination(timeline_api):
    _, payload = get(timeline_api, {"focus_id": "event:event-1", "limit": 2, "offset": 1})
    assert payload["focus_id"] == "event:event-1"
    assert payload["pagination"]["limit"] == 2
    assert payload["pagination"]["offset"] == 1


@pytest.mark.parametrize("params", [
    {"limit": "bad"}, {"offset": "bad"}, {"start": "bad"},
    {"start": 20, "end": 10}, {"focus_id": "invalid"}, {"object_type": "audit"},
])
def test_api_invalid_parameters_are_400(timeline_api, params):
    with pytest.raises(urllib.error.HTTPError) as error:
        get(timeline_api, params)
    assert error.value.code == 400


def test_api_is_get_only_and_read_only(timeline_api):
    before = timeline_sources()
    get(timeline_api, {"event_id": "event-1"})
    after = timeline_sources()
    assert before == after
