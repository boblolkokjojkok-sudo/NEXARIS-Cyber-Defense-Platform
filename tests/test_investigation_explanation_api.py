from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest

import api_server
import investigation_explanation
from tests.test_investigation_explanation import sources


@pytest.fixture
def explanation_api(monkeypatch):
    monkeypatch.setattr(investigation_explanation.investigation_graph, "load_sources", sources)
    monkeypatch.setattr(api_server.audit_log, "record", lambda *args, **kwargs: None)
    assert api_server.start("127.0.0.1", 0)
    yield f"http://127.0.0.1:{api_server._SERVER.server_address[1]}"
    api_server.stop()


@pytest.mark.parametrize("query", [
    "event_id=event-1", "detection_id=detection-1",
    "alert_id=alert-1", "incident_id=incident-1",
])
def test_explanation_api_contract(explanation_api, query):
    with urllib.request.urlopen(f"{explanation_api}/api/v1/investigation/explanation?{query}", timeout=3) as response:
        payload = json.loads(response.read())
    assert response.status == 200
    assert payload["detection"]["rule_id"] == "RULE_TEST"
    assert payload["explanation"]["completeness"] == "COMPLETE"


@pytest.mark.parametrize("query", ["", "event_id=event-1&alert_id=alert-1"])
def test_explanation_api_rejects_invalid_parameters(explanation_api, query):
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(f"{explanation_api}/api/v1/investigation/explanation?{query}", timeout=3)
    assert error.value.code == 400


def test_api_is_get_only_and_does_not_mutate_sources(explanation_api):
    before = sources()
    with urllib.request.urlopen(f"{explanation_api}/api/v1/investigation/explanation?event_id=event-1", timeout=3):
        pass
    after = sources()
    assert before == after
