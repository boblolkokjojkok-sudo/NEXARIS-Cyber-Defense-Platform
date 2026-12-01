import json
from pathlib import Path

import audit_log


def test_chain_and_tampering(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit_log, "_PATH", path)
    assert audit_log.verify()["status"] == "NO_DATA"
    assert audit_log.record("first")["persisted"]
    assert audit_log.record("second")["persisted"]
    assert audit_log.verify()["status"] == "VALID"
    rows = path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(rows[0])
    entry["action"] = "changed"
    rows[0] = json.dumps(entry)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert audit_log.verify()["status"] == "INVALID"
    assert not audit_log.record("third")["persisted"]


def test_legacy_preserved_and_bounded_recent(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(audit_log, "_PATH", path)
    original = '{"action":"legacy"}\n'
    path.write_text(original, encoding="utf-8")
    audit_log.record("new")
    assert path.read_text(encoding="utf-8").startswith(original)
    assert audit_log.verify()["status"] == "PARTIAL"
    assert len(audit_log.recent(1)) == 1
    assert audit_log.recent(0) == []


def test_api_integrity(tmp_path, monkeypatch):
    import api_server
    monkeypatch.setattr(audit_log, "_PATH", tmp_path / "audit.jsonl")
    assert api_server._payload("/api/v1/audit/integrity")["status"] == "NO_DATA"
