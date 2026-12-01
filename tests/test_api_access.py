import json
import pytest
from security.api_access import authorize


def test_local_compatibility_remote_denial(monkeypatch):
    monkeypatch.delenv("NEXARIS_API_PRINCIPALS", raising=False)
    assert authorize("127.0.0.1", "", "GET", "/api/v1/platform")[0] == 200
    assert authorize("192.0.2.1", "", "GET", "/api/v1/platform")[0] == 403


@pytest.mark.parametrize("role,status", [("VIEWER", 403), ("ANALYST", 403), ("RESPONDER", 200), ("ADMIN", 200)])
def test_response_roles(monkeypatch, role, status):
    monkeypatch.setenv("NEXARIS_API_PRINCIPALS", json.dumps([{"actor": "alice", "role": role, "token": "a" * 32}]))
    result, principal = authorize("127.0.0.1", "Bearer " + "a" * 32, "POST", "/api/v1/response/actions")
    assert result == status
    assert principal["actor"] == "alice"
    assert authorize("127.0.0.1", "", "GET", "/api/v1/platform")[0] == 401


def test_invalid_configuration_fails_closed(monkeypatch):
    monkeypatch.setenv("NEXARIS_API_PRINCIPALS", "broken")
    assert authorize("127.0.0.1", "", "GET", "/api/v1/platform")[0] == 503
