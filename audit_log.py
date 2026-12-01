"""Append-only local audit trail for operator actions and state changes."""
from datetime import datetime, timezone
import json
from pathlib import Path
import threading
import hashlib
import logging
from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar

_CONTEXT = ContextVar("audit_request_context", default=None)


@contextmanager
def request_context(request_id, actor):
    """Scope trusted API identity to this execution context, always resetting it."""
    token = _CONTEXT.set({"request_id": str(request_id), "actor": str(actor)})
    try:
        yield
    finally:
        _CONTEXT.reset(token)

_lock = threading.Lock()
_PATH = Path("network_analyzer_audit.jsonl")
_GENESIS = "0" * 64
_last_hash = None
_verified_path = None


def _digest(entry):
    value = {key: value for key, value in entry.items() if key != "integrity"}
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":"), default=str).encode("utf-8")).hexdigest()


def _verify():
    previous = _GENESIS
    total = legacy = chained = 0
    errors = []
    try:
        with _PATH.open(encoding="utf-8") as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                total += 1
                try:
                    entry = json.loads(line)
                    if not isinstance(entry, dict):
                        raise ValueError("record is not an object")
                    integrity = entry.get("integrity")
                    if integrity is None:
                        legacy += 1
                        if chained:
                            errors.append({"line": number, "reason": "UNCHAINED_RECORD_AFTER_CHAIN"})
                        previous = hashlib.sha256(line.rstrip("\r\n").encode("utf-8")).hexdigest()
                        continue
                    chained += 1
                    if not isinstance(integrity, dict) or integrity != {
                        "algorithm": "SHA256", "previous_hash": previous,
                        "record_hash": hashlib.sha256((previous + _digest(entry)).encode("ascii")).hexdigest(),
                    }:
                        errors.append({"line": number, "reason": "CHAIN_MISMATCH"})
                    previous = integrity.get("record_hash", "") if isinstance(integrity, dict) else ""
                except (ValueError, TypeError, UnicodeError):
                    errors.append({"line": number, "reason": "INVALID_RECORD"})
    except FileNotFoundError:
        pass
    except (OSError, UnicodeError) as exc:
        errors.append({"line": None, "reason": type(exc).__name__})
    return {"status": "INVALID" if errors else ("PARTIAL" if legacy else ("VALID" if chained else "NO_DATA")),
            "records": total, "chained_records": chained, "legacy_records": legacy,
            "errors": errors, "last_hash": previous,
            "limitations": ["Legacy records are not integrity protected.",
                            "Local hash chaining cannot detect full rewriting or tail deletion without an external checkpoint.",
                            "Single-process writer only; no WORM or external immutable storage."]}


def verify():
    """Verify the local chain without modifying legacy records or claiming immutability."""
    with _lock:
        return _verify()


def configure(path=None):
    global _PATH, _last_hash, _verified_path
    if path:
        _PATH = Path(path)
        _last_hash = None
        _verified_path = None


def record(action, actor="local", details=None):
    context = _CONTEXT.get()
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": context["actor"] if context else actor,
        "action": str(action),
        "details": details or {},
    }
    if context:
        entry["request_id"] = context["request_id"]
    global _last_hash, _verified_path
    with _lock:
        try:
            if _verified_path != _PATH or _last_hash is None:
                result = _verify()
                if result["status"] == "INVALID":
                    raise OSError("Audit integrity verification failed; append refused")
                _last_hash = result["last_hash"]
                _verified_path = _PATH
            previous = _last_hash
            entry["integrity"] = {
                "algorithm": "SHA256", "previous_hash": previous,
                "record_hash": hashlib.sha256((previous + _digest(entry)).encode("ascii")).hexdigest(),
            }
            _PATH.parent.mkdir(parents=True, exist_ok=True)
            with _PATH.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
                fh.flush()
            _last_hash = entry["integrity"]["record_hash"]
            entry["persisted"] = True
        except OSError as exc:
            logging.getLogger(__name__).error("Audit write failed: %s", exc)
            entry["persisted"] = False
            entry["write_error"] = str(exc)
    return entry


def recent(limit=100):
    try:
        limit = max(0, min(int(limit), 10000))
        if not limit:
            return []
        with _lock, _PATH.open(encoding="utf-8") as stream:
            lines = deque((line for line in stream if line.strip()), maxlen=limit)
        return [json.loads(line) for line in lines if line.strip()]
    except (OSError, ValueError):
        return []
