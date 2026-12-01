import pytest
import audit_log
from response import approvals


def test_domain_context_and_reset(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_log, "_PATH", tmp_path / "audit.jsonl")
    with audit_log.request_context("request-1", "alice"):
        row = approvals.request_action("MONITOR", "192.0.2.1", "alice")
    entry = audit_log.recent(1)[0]
    assert entry["actor"] == "alice"
    assert entry["request_id"] == "request-1"
    assert entry["details"]["action_id"] == row["action_id"]
    assert "request_id" not in audit_log.record("outside")
    assert audit_log.verify()["status"] == "VALID"


def test_context_restored_on_exception(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_log, "_PATH", tmp_path / "audit.jsonl")
    with audit_log.request_context("outer", "alice"):
        with pytest.raises(ValueError):
            with audit_log.request_context("inner", "bob"):
                raise ValueError("test")
        assert audit_log.record("outer")["actor"] == "alice"
    assert audit_log.record("outside")["actor"] == "local"
