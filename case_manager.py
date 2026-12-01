"""Persistent case-management layer for NEXARIS investigations.

Cases are operator-created containers around observed incidents/evidence. This
module stores metadata and references only; it never invents telemetry or
changes detection decisions.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from contextlib import contextmanager

import state
import incident_manager
import investigation_engine
import audit_log

_LOCK = threading.RLock()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    priority TEXT NOT NULL,
    assignee TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '[]',
    incident_id TEXT,
    summary TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS case_notes (
    note_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    author TEXT NOT NULL,
    text TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS case_evidence (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    kind TEXT NOT NULL,
    ref_id TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_cases_updated ON cases(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_case_notes_case ON case_notes(case_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_case_evidence_case ON case_evidence(case_id, created_at DESC);
"""

_ALLOWED_STATUS = {"OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"}
_ALLOWED_PRIORITY = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


@contextmanager
def _connect():
    path = Path(state.database_path or "network_analyzer.db")
    con = sqlite3.connect(path, timeout=10.0)
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA busy_timeout=10000")
        con.executescript(_SCHEMA)
        with con:
            yield con
    finally:
        con.close()


def _loads(value, fallback):
    try:
        result = json.loads(value)
        return result
    except Exception:
        return fallback


def _case_row(row):
    if not row:
        return None
    return {
        "case_id": row[0], "created_at": row[1], "updated_at": row[2],
        "title": row[3], "status": row[4], "priority": row[5],
        "assignee": row[6], "tags": _loads(row[7], []),
        "incident_id": row[8], "summary": row[9],
        "metadata": _loads(row[10], {}),
    }


def _touch(con, case_id):
    con.execute("UPDATE cases SET updated_at=? WHERE case_id=?", (time.time(), case_id))


def ensure_schema():
    with _LOCK:
        with _connect():
            pass


def list_cases(status=None, priority=None, limit=200):
    ensure_schema()
    clauses, args = [], []
    if status:
        clauses.append("status=?"); args.append(str(status).upper())
    if priority:
        clauses.append("priority=?"); args.append(str(priority).upper())
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    limit = max(1, min(int(limit), 1000))
    with _connect() as con:
        rows = con.execute(
            f"SELECT case_id,created_at,updated_at,title,status,priority,assignee,tags,incident_id,summary,metadata "
            f"FROM cases{where} ORDER BY updated_at DESC LIMIT ?", (*args, limit)
        ).fetchall()
    return [_case_row(r) for r in rows]


def snapshot(limit=200):
    """Read existing case and evidence rows without creating or changing schema."""
    path = Path(state.database_path or "network_analyzer.db")
    if not path.exists() or not path.is_file():
        return []
    limit = max(1, min(int(limit), 500))
    uri = f"file:{path.resolve()}?mode=ro"
    try:
        with _LOCK:
            con = sqlite3.connect(uri, uri=True, timeout=2.0)
            try:
                rows = con.execute(
                    "SELECT case_id,created_at,updated_at,title,status,priority,assignee,tags,incident_id,summary,metadata "
                    "FROM cases ORDER BY updated_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
                cases = [_case_row(row) for row in rows]
                if not cases:
                    return []
                case_ids = [case["case_id"] for case in cases]
                placeholders = ",".join("?" for _ in case_ids)
                evidence_rows = con.execute(
                    "SELECT evidence_id,case_id,created_at,kind,ref_id,label,metadata "
                    f"FROM case_evidence WHERE case_id IN ({placeholders}) ORDER BY created_at DESC",
                    case_ids,
                ).fetchall()
            finally:
                con.close()
    except sqlite3.OperationalError:
        return []
    evidence_by_case = {case_id: [] for case_id in case_ids}
    for row in evidence_rows:
        evidence_by_case[row[1]].append({
            "evidence_id": row[0],
            "case_id": row[1],
            "created_at": row[2],
            "kind": row[3],
            "ref_id": row[4],
            "label": row[5],
            "metadata": _loads(row[6], {}),
        })
    for case in cases:
        case["evidence"] = evidence_by_case.get(case["case_id"], [])
    return cases


def get_case(case_id):
    ensure_schema()
    with _connect() as con:
        row = con.execute(
            "SELECT case_id,created_at,updated_at,title,status,priority,assignee,tags,incident_id,summary,metadata "
            "FROM cases WHERE case_id=?", (str(case_id),)
        ).fetchone()
        case = _case_row(row)
        if not case:
            return None
        notes = con.execute(
            "SELECT note_id,created_at,author,text FROM case_notes WHERE case_id=? ORDER BY created_at DESC",
            (case_id,)
        ).fetchall()
        evidence = con.execute(
            "SELECT evidence_id,created_at,kind,ref_id,label,metadata FROM case_evidence "
            "WHERE case_id=? ORDER BY created_at DESC", (case_id,)
        ).fetchall()
    case["notes"] = [
        {"note_id": r[0], "created_at": r[1], "author": r[2], "text": r[3]}
        for r in notes
    ]
    case["evidence"] = [
        {"evidence_id": r[0], "created_at": r[1], "kind": r[2], "ref_id": r[3],
         "label": r[4], "metadata": _loads(r[5], {})}
        for r in evidence
    ]
    if case.get("incident_id"):
        case["incident"] = investigation_engine.build_incident(case["incident_id"])
    else:
        case["incident"] = None
    return case


def create_case(title, incident_id=None, priority="MEDIUM", assignee="", tags=None, summary="", metadata=None):
    title = str(title or "").strip()
    if not title:
        raise ValueError("title is required")
    priority = str(priority or "MEDIUM").upper()
    if priority not in _ALLOWED_PRIORITY:
        raise ValueError("invalid priority")
    if incident_id:
        incident = incident_manager.snapshot()
        if not any(str(x.get("incident_id")) == str(incident_id) for x in incident):
            raise ValueError("incident not found")
    now = time.time()
    case_id = "CASE-" + uuid.uuid4().hex[:12].upper()
    tags = [str(x).strip() for x in (tags or []) if str(x).strip()]
    with _LOCK:
        with _connect() as con:
            con.execute(
                "INSERT INTO cases(case_id,created_at,updated_at,title,status,priority,assignee,tags,incident_id,summary,metadata) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (case_id, now, now, title, "OPEN", priority, str(assignee or "").strip(),
                 json.dumps(list(dict.fromkeys(tags))), incident_id,
                 str(summary or "").strip(), json.dumps(metadata or {}, ensure_ascii=False, default=str))
            )
    audit_log.record("case_created", details={"case_id": case_id, "incident_id": incident_id, "priority": priority})
    return get_case(case_id)


def update_case(case_id, title=None, status=None, priority=None, assignee=None, tags=None, summary=None):
    current = get_case(case_id)
    if not current:
        return None
    values, args = [], []
    if title is not None:
        title = str(title).strip()
        if not title: raise ValueError("title cannot be empty")
        values.append("title=?"); args.append(title)
    if status is not None:
        status = str(status).upper()
        if status not in _ALLOWED_STATUS: raise ValueError("invalid status")
        values.append("status=?"); args.append(status)
    if priority is not None:
        priority = str(priority).upper()
        if priority not in _ALLOWED_PRIORITY: raise ValueError("invalid priority")
        values.append("priority=?"); args.append(priority)
    if assignee is not None:
        values.append("assignee=?"); args.append(str(assignee).strip())
    if tags is not None:
        clean = list(dict.fromkeys(str(x).strip() for x in tags if str(x).strip()))
        values.append("tags=?"); args.append(json.dumps(clean, ensure_ascii=False))
    if summary is not None:
        values.append("summary=?"); args.append(str(summary).strip())
    if values:
        values.append("updated_at=?"); args.append(time.time()); args.append(str(case_id))
        with _LOCK:
            with _connect() as con:
                con.execute(f"UPDATE cases SET {','.join(values)} WHERE case_id=?", args)
        audit_log.record("case_updated", details={"case_id": case_id, "fields": [x.split('=')[0] for x in values if x != "updated_at=?"]})
    return get_case(case_id)


def add_note(case_id, text, author="local"):
    text = str(text or "").strip()
    if not text: raise ValueError("note text is required")
    if not get_case(case_id): return None
    note_id = "NOTE-" + uuid.uuid4().hex[:12].upper()
    now = time.time()
    with _LOCK:
        with _connect() as con:
            con.execute("INSERT INTO case_notes VALUES(?,?,?,?,?)", (note_id, case_id, now, str(author or "local"), text))
            _touch(con, case_id)
    audit_log.record("case_note_added", details={"case_id": case_id, "note_id": note_id})
    return get_case(case_id)


def add_evidence(case_id, kind, ref_id, label="", metadata=None):
    if not get_case(case_id): return None
    kind, ref_id = str(kind or "").strip().lower(), str(ref_id or "").strip()
    if not kind or not ref_id: raise ValueError("kind and ref_id are required")
    evidence_id = "EVD-" + uuid.uuid4().hex[:12].upper()
    now = time.time()
    with _LOCK:
        with _connect() as con:
            con.execute("INSERT INTO case_evidence VALUES(?,?,?,?,?,?,?)", (
                evidence_id, case_id, now, kind, ref_id, str(label or "").strip(),
                json.dumps(metadata or {}, ensure_ascii=False, default=str)))
            _touch(con, case_id)
    audit_log.record("case_evidence_added", details={"case_id": case_id, "evidence_id": evidence_id, "kind": kind})
    return get_case(case_id)


def delete_case(case_id):
    # Keep this intentionally disabled: cases are evidence-management records.
    # Status CLOSED is the supported lifecycle end-state.
    return False
