"""Maker-checker response action lifecycle for NEXARIS.

This module records the controlled response workflow:

    REQUESTED -> (APPROVED | REJECTED) -> EXECUTED -> VERIFIED

High-risk actions require maker-checker approval: the approver must be a
different actor than the requester. The platform never enforces an action on the
network; ``mark_executed`` records that a human performed the manual step. Every
transition is written to the local audit trail.
"""
from __future__ import annotations

import threading
import time
import uuid
import sqlite3
import json
from pathlib import Path
from contextlib import contextmanager
from typing import Any

import audit_log
from response import playbooks

PENDING = "PENDING_APPROVAL"
APPROVED = "APPROVED"
REJECTED = "REJECTED"
EXECUTED = "EXECUTED"
VERIFIED = "VERIFIED"
CANCELLED = "CANCELLED"

_TERMINAL = {REJECTED, VERIFIED, CANCELLED}
_VERIFICATION_OUTCOMES = {"SUCCESS", "FAILED", "INCONCLUSIVE", "UNKNOWN"}
_MAX_ACTIONS = 2000

_mutex = threading.RLock()
_actions: dict[str, dict[str, Any]] = {}
_storage_path = None


def configure_storage(path=None):
    """Enable durable single-process storage, or disable it without deleting data."""
    global _storage_path
    with _mutex:
        if path is None:
            _storage_path = None
            return
        target = Path(path)
        con = sqlite3.connect(target, timeout=10)
        try:
            with con:
                con.execute("CREATE TABLE IF NOT EXISTS response_actions (action_id TEXT PRIMARY KEY, data TEXT NOT NULL)")
                rows = con.execute("SELECT data FROM response_actions").fetchall()
            loaded = {}
            for (data,) in rows:
                record = json.loads(data)
                loaded[record["action_id"]] = record
            if len(loaded) > _MAX_ACTIONS:
                raise ValueError("response ledger exceeds in-memory capacity")
        finally:
            con.close()
        _actions.clear()
        _actions.update(loaded)
        _storage_path = target


@contextmanager
def _locked():
    with _mutex:
        before = _copy(_actions) if _storage_path else None
        try:
            yield
            if _storage_path and _actions != before:
                con = sqlite3.connect(_storage_path, timeout=10)
                try:
                    with con:
                        for action_id, record in _actions.items():
                            if before.get(action_id) != record:
                                con.execute("INSERT OR REPLACE INTO response_actions VALUES (?, ?)",
                                            (action_id, json.dumps(record, ensure_ascii=False)))
                finally:
                    con.close()
        except Exception:
            if before is not None:
                _actions.clear()
                _actions.update(before)
            raise


# A fresh context manager is needed per thread/entry.
class _LockFactory:
    def __enter__(self):
        stack = getattr(self.local, "stack", [])
        context = _locked()
        stack.append(context)
        self.local.stack = stack
        return context.__enter__()

    def __exit__(self, *args):
        return self.local.stack.pop().__exit__(*args)

    def __init__(self):
        self.local = threading.local()


_lock = _LockFactory()


def _now() -> float:
    return time.time()


def _trim_locked() -> None:
    if _storage_path and len(_actions) > _MAX_ACTIONS:
        raise ValueError("response ledger capacity reached; archive before adding actions")
    if len(_actions) <= _MAX_ACTIONS:
        return
    ordered = sorted(_actions.values(), key=lambda item: item["created_at"])
    for record in ordered[: len(_actions) - _MAX_ACTIONS]:
        _actions.pop(record["action_id"], None)


def _copy(record: dict[str, Any]) -> dict[str, Any]:
    import copy
    return copy.deepcopy(record)


def _history(record: dict[str, Any], actor: str, action: str, note: str = "") -> None:
    record["history"].append({
        "timestamp": _now(),
        "actor": str(actor or "local"),
        "action": action,
        "note": str(note or ""),
    })
    record["updated_at"] = _now()


def reset() -> None:
    # Compatibility/test reset only: never delete durable evidence records.
    global _storage_path
    with _mutex:
        _storage_path = None
        _actions.clear()


def get(action_id: str) -> dict[str, Any] | None:
    with _lock:
        record = _actions.get(str(action_id))
        return _copy(record) if record else None


def snapshot(limit: int = 200) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 1000))
    with _lock:
        rows = sorted(_actions.values(), key=lambda item: item["updated_at"], reverse=True)
        return [_copy(record) for record in rows[:limit]]


def for_incident(incident_id: str) -> list[dict[str, Any]]:
    """Return actions linked to an incident, newest first."""
    if not str(incident_id or "").strip():
        return []
    target = str(incident_id)
    with _lock:
        rows = [record for record in _actions.values() if str(record.get("incident_id")) == target]
        return [_copy(record) for record in sorted(rows, key=lambda item: item["updated_at"], reverse=True)]


def for_case(case_id: str) -> list[dict[str, Any]]:
    """Return actions linked to a case, newest first."""
    if not str(case_id or "").strip():
        return []
    target = str(case_id)
    with _lock:
        rows = [record for record in _actions.values() if str(record.get("case_id")) == target]
        return [_copy(record) for record in sorted(rows, key=lambda item: item["updated_at"], reverse=True)]


def summary(actions: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Return a deterministic summary of the given (or all) actions."""
    rows = snapshot(1000) if actions is None else list(actions)
    by_status: dict[str, int] = {}
    by_risk: dict[str, int] = {}
    by_outcome: dict[str, int] = {}
    pending = 0
    executed = 0
    verified = 0
    for record in rows:
        status = str(record.get("status") or "UNKNOWN")
        by_status[status] = by_status.get(status, 0) + 1
        risk = str(record.get("risk_level") or "UNKNOWN")
        by_risk[risk] = by_risk.get(risk, 0) + 1
        if status == PENDING:
            pending += 1
        if status == EXECUTED:
            executed += 1
        if status == VERIFIED:
            verified += 1
        outcome = record.get("verification_outcome")
        if outcome:
            outcome = str(outcome)
            by_outcome[outcome] = by_outcome.get(outcome, 0) + 1
    return {
        "total": len(rows),
        "by_status": by_status,
        "by_risk": by_risk,
        "by_verification_outcome": by_outcome,
        "pending_approval": pending,
        "executed": executed,
        "verified": verified,
        "automated": 0,
    }


def request_action(
    action_type: str,
    target: str,
    requested_by: str,
    *,
    reason: str = "",
    playbook_id: str | None = None,
    incident_id: str | None = None,
    case_id: str | None = None,
    blast_radius: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a response action request. High-risk actions start pending approval."""
    action_type = str(action_type or "").upper()
    if action_type not in playbooks.ACTION_TYPES:
        raise ValueError(f"unknown action_type: {action_type}")
    if not str(target or "").strip():
        raise ValueError("target is required")
    if not str(requested_by or "").strip():
        raise ValueError("requested_by is required")

    meta = playbooks.ACTION_TYPES[action_type]
    risk_level = str(meta["risk_level"]).upper()
    requires_approval = bool(meta["requires_approval"]) or risk_level in {"HIGH", "CRITICAL"}
    status = PENDING if requires_approval else APPROVED

    record = {
        "action_id": f"act-{uuid.uuid4().hex[:12]}",
        "created_at": _now(),
        "updated_at": _now(),
        "requested_by": str(requested_by),
        "action_type": action_type,
        "title": meta["title"],
        "target": str(target),
        "risk_level": risk_level,
        "requires_approval": requires_approval,
        "status": status,
        "playbook_id": playbook_id,
        "incident_id": incident_id,
        "case_id": case_id,
        "reason": str(reason or ""),
        "blast_radius": blast_radius,
        "automated": False,
        "enforcement": "MANUAL",
        "history": [],
        "approvals": [],
        "rejections": [],
        "executed_at": None,
        "executed_by": None,
        "verified_at": None,
        "verified_by": None,
        "verification_outcome": None,
    }
    _history(record, requested_by, "requested", reason)
    with _lock:
        _actions[record["action_id"]] = record
        _trim_locked()
    audit_log.record("response_action_requested", actor=str(requested_by), details={
        "action_id": record["action_id"], "action_type": action_type,
        "target": record["target"], "risk_level": risk_level, "status": status,
    })
    return _copy(record)


def approve(action_id: str, approver: str, note: str = "") -> dict[str, Any]:
    if not str(approver or "").strip():
        raise ValueError("approver is required")
    with _lock:
        record = _actions.get(str(action_id))
        if record is None:
            raise ValueError(f"action not found: {action_id}")
        if record["status"] != PENDING:
            raise ValueError(f"action is not pending approval: {record['status']}")
        if str(approver) == record["requested_by"]:
            raise ValueError("maker-checker: approver must differ from requester")
        record["status"] = APPROVED
        record["approvals"].append({"approver": str(approver), "note": str(note or ""), "timestamp": _now()})
        _history(record, approver, "approved", note)
        result = _copy(record)
    audit_log.record("response_action_approved", actor=str(approver), details={
        "action_id": result["action_id"], "risk_level": result["risk_level"], "target": result["target"],
    })
    return result


def reject(action_id: str, approver: str, reason: str = "") -> dict[str, Any]:
    if not str(approver or "").strip():
        raise ValueError("approver is required")
    with _lock:
        record = _actions.get(str(action_id))
        if record is None:
            raise ValueError(f"action not found: {action_id}")
        if record["status"] != PENDING:
            raise ValueError(f"action is not pending approval: {record['status']}")
        record["status"] = REJECTED
        record["rejections"].append({"approver": str(approver), "reason": str(reason or ""), "timestamp": _now()})
        _history(record, approver, "rejected", reason)
        result = _copy(record)
    audit_log.record("response_action_rejected", actor=str(approver), details={
        "action_id": result["action_id"], "reason": str(reason or ""),
    })
    return result


def mark_executed(action_id: str, actor: str, note: str = "") -> dict[str, Any]:
    if not str(actor or "").strip():
        raise ValueError("actor is required")
    with _lock:
        record = _actions.get(str(action_id))
        if record is None:
            raise ValueError(f"action not found: {action_id}")
        if record["status"] != APPROVED:
            raise ValueError(f"action is not approved: {record['status']}")
        record["status"] = EXECUTED
        record["executed_at"] = _now()
        record["executed_by"] = str(actor)
        _history(record, actor, "executed", note)
        result = _copy(record)
    audit_log.record("response_action_executed", actor=str(actor), details={
        "action_id": result["action_id"], "target": result["target"], "manual": True,
    })
    return result


def verify(action_id: str, actor: str, outcome: str, note: str = "") -> dict[str, Any]:
    if not str(actor or "").strip():
        raise ValueError("actor is required")
    outcome = str(outcome or "").upper()
    if outcome not in _VERIFICATION_OUTCOMES:
        raise ValueError(f"invalid verification outcome: {outcome}")
    with _lock:
        record = _actions.get(str(action_id))
        if record is None:
            raise ValueError(f"action not found: {action_id}")
        if record["status"] != EXECUTED:
            raise ValueError(f"action is not executed: {record['status']}")
        record["status"] = VERIFIED
        record["verified_at"] = _now()
        record["verified_by"] = str(actor)
        record["verification_outcome"] = outcome
        _history(record, actor, "verified", f"{outcome}: {note}".strip(": "))
        result = _copy(record)
    audit_log.record("response_action_verified", actor=str(actor), details={
        "action_id": result["action_id"], "outcome": outcome,
    })
    return result


def cancel(action_id: str, actor: str, reason: str = "") -> dict[str, Any]:
    if not str(actor or "").strip():
        raise ValueError("actor is required")
    with _lock:
        record = _actions.get(str(action_id))
        if record is None:
            raise ValueError(f"action not found: {action_id}")
        if record["status"] in _TERMINAL or record["status"] == EXECUTED:
            raise ValueError(f"action cannot be cancelled: {record['status']}")
        record["status"] = CANCELLED
        _history(record, actor, "cancelled", reason)
        result = _copy(record)
    audit_log.record("response_action_cancelled", actor=str(actor), details={
        "action_id": result["action_id"], "reason": str(reason or ""),
    })
    return result
