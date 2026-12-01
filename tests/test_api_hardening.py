import http.client
import threading
import json
from http.server import ThreadingHTTPServer

import pytest
import api_server


@pytest.fixture
def client():
    server = ThreadingHTTPServer(("127.0.0.1", 0), api_server._Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection(*server.server_address, timeout=5)
    try:
        yield connection
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_security_headers_on_error(client):
    client.request("GET", "/not-found", headers={"X-Request-ID": "untrusted"})
    response = client.getresponse()
    response.read()
    assert response.status == 404
    assert response.getheader("X-Content-Type-Options") == "nosniff"
    assert response.getheader("X-Frame-Options") == "DENY"
    assert len(response.getheader("X-Request-ID")) == 32
    assert response.getheader("X-Request-ID") != "untrusted"


def test_bounded_query(client):
    client.request("GET", "/api/v1/platform?" + "&".join("a=1" for _ in range(65)))
    response = client.getresponse()
    response.read()
    assert response.status == 400


@pytest.mark.parametrize("body", ["[]", "null", "42"])
def test_post_requires_object(client, body):
    client.request("POST", "/api/v1/cases", body=body)
    response = client.getresponse()
    response.read()
    assert response.status == 400


def test_authenticated_actor_cannot_be_spoofed(client, monkeypatch):
    monkeypatch.setenv("NEXARIS_API_PRINCIPALS", json.dumps([
        {"actor": "alice", "role": "RESPONDER", "token": "a" * 32}]))
    monkeypatch.setattr(api_server.audit_log, "record", lambda *args, **kwargs: None)
    captured = []
    monkeypatch.setattr(api_server, "_response_action_post",
                        lambda path, payload: captured.append(payload) or {"ok": True})
    client.request("POST", "/api/v1/response/actions", body=json.dumps({"actor": "bob", "requested_by": "bob"}),
                   headers={"Authorization": "Bearer " + "a" * 32})
    response = client.getresponse()
    response.read()
    assert response.status == 200
    assert captured[0]["actor"] == captured[0]["requested_by"] == "alice"


def test_authenticated_mutation_audit_has_request_id(client, monkeypatch):
    monkeypatch.setenv("NEXARIS_API_PRINCIPALS", json.dumps([
        {"actor": "alice", "role": "RESPONDER", "token": "a" * 32}]))
    records = []
    monkeypatch.setattr(api_server.audit_log, "record",
                        lambda action, actor="local", details=None: records.append(
                            {"action": action, "actor": actor, "details": details or {}}))
    monkeypatch.setattr(api_server, "_response_action_post", lambda path, payload: {"ok": True})
    client.request("POST", "/api/v1/response/actions", body="{}",
                   headers={"Authorization": "Bearer " + "a" * 32})
    response = client.getresponse()
    response.read()
    assert response.status == 200
    completed = next(row for row in records if row["action"] == "api_mutation_completed")
    assert completed["actor"] == "alice"
    assert len(completed["details"]["request_id"]) == 32


@pytest.mark.parametrize("path,body,status", [
    ("/unknown", "{}", 404),
    ("/api/v1/cases", "[]", 400),
])
def test_early_post_outcome_is_audited(client, monkeypatch, path, body, status):
    monkeypatch.delenv("NEXARIS_API_PRINCIPALS", raising=False)
    records = []
    monkeypatch.setattr(api_server.audit_log, "record",
                        lambda action, actor="local", details=None: records.append(
                            {"action": action, "actor": actor, "details": details or {}}))
    client.request("POST", path + "?token=never-log", body=body)
    response = client.getresponse()
    response.read()
    assert response.status == status
    outcomes = [row for row in records if row["action"] == "api_post_outcome"]
    assert len(outcomes) == 1
    assert outcomes[0]["details"]["request_id"] == response.getheader("X-Request-ID")
    assert outcomes[0]["details"]["path"] == path
    assert outcomes[0]["actor"] == "UNKNOWN"
    assert not outcomes[0]["details"]["authenticated"]
