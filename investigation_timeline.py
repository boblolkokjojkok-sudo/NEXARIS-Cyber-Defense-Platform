"""Bounded read-only timeline projection over existing NEXARIS objects."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, time as datetime_time, timezone
import logging
from typing import Any, Iterable, Mapping

import investigation_graph
from core.contracts import normalize_severity
from core.object_refs import ObjectReference, parse_node_id


LOGGER = logging.getLogger(__name__)
DEFAULT_LIMIT = 100
MAX_LIMIT = 1000
MAX_OFFSET = 100_000
DEFAULT_FOCUS_WINDOW_SECONDS = 30 * 60
MAX_FOCUS_SPAN_SECONDS = 24 * 60 * 60
MAX_WARNINGS = 200
OBJECT_FILTERS = (
    "packet_id", "flow_id", "host_id", "process_id", "event_id",
    "detection_id", "alert_id", "incident_id", "case_id", "evidence_id",
)


@dataclass(frozen=True, slots=True)
class TimelineWarning:
    code: str
    message: str
    object_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "object_id": self.object_id}


@dataclass(frozen=True, slots=True)
class TimelineEvent:
    timeline_id: str
    timestamp: str
    timestamp_epoch: float
    timestamp_precision: str
    object_type: str
    object_id: str
    title: str
    summary: str
    severity: str
    source: str
    metadata: Mapping[str, Any] = field(default_factory=dict)
    related_objects: tuple[Mapping[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "timeline_id": self.timeline_id,
            "timestamp": self.timestamp,
            "timestamp_epoch": self.timestamp_epoch,
            "timestamp_precision": self.timestamp_precision,
            "object_type": self.object_type,
            "object_id": self.object_id,
            "title": self.title,
            "summary": self.summary,
            "severity": self.severity,
            "source": self.source,
            "metadata": dict(self.metadata),
            "related_objects": [dict(item) for item in self.related_objects],
        }


def parse_timestamp(
    value: Any,
    *,
    clock_date: date | None = None,
) -> tuple[float, str]:
    """Normalize supported absolute timestamps.

    A bare HH:MM:SS value is only accepted when an explicit date is supplied.
    This prevents a time-only value from silently being attached to today's date
    and creating false temporal relationships in investigations.
    """
    epoch, text, _precision = _parse_timestamp_info(value, clock_date=clock_date)
    return epoch, text


def _parse_timestamp_info(
    value: Any,
    *,
    clock_date: date | None = None,
) -> tuple[float, str, str]:
    if value is None or value == "":
        raise ValueError("missing timestamp")
    if isinstance(value, datetime):
        parsed = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        epoch = parsed.timestamp()
        return epoch, parsed.astimezone(timezone.utc).isoformat(), "DATETIME"
    if isinstance(value, (int, float)):
        epoch = float(value)
        if epoch <= 0:
            raise ValueError("invalid timestamp")
        return epoch, datetime.fromtimestamp(epoch, timezone.utc).isoformat(), "EPOCH"
    text = str(value).strip()
    if not text:
        raise ValueError("missing timestamp")
    try:
        epoch = float(text)
        if epoch <= 0:
            raise ValueError("invalid timestamp")
        return epoch, datetime.fromtimestamp(epoch, timezone.utc).isoformat(), "EPOCH"
    except ValueError:
        pass
    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp(), parsed.astimezone(timezone.utc).isoformat(), "ISO8601"
    except ValueError:
        pass
    try:
        parsed_clock = datetime.strptime(text, "%H:%M:%S").time()
    except ValueError as error:
        raise ValueError(f"invalid timestamp: {text}") from error
    if clock_date is None:
        raise ValueError("time-only timestamp requires an explicit date")
    parsed = datetime.combine(clock_date, parsed_clock, tzinfo=timezone.utc)
    return parsed.timestamp(), text, "TIME_ONLY"


_SENSITIVE_KEYS = {
    "raw_hex", "payload", "raw_payload", "password", "token", "cookie",
    "credentials", "credential", "secret", "api_key", "apikey",
    "access_token", "refresh_token", "authorization", "private_key",
}


def _safe_metadata(row: Mapping[str, Any]) -> dict[str, Any]:
    """Return recursively sanitized metadata safe for Timeline projection."""
    def sanitize(value: Any) -> Any:
        if isinstance(value, Mapping):
            result: dict[str, Any] = {}
            for key, nested in value.items():
                normalized = str(key).strip().lower().replace("-", "_")
                if (
                    normalized in _SENSITIVE_KEYS
                    or normalized.endswith("_token")
                    or normalized.endswith("_password")
                    or normalized.endswith("_secret")
                    or normalized.endswith("_credentials")
                ):
                    continue
                result[str(key)] = sanitize(nested)
            return result
        if isinstance(value, (list, tuple)):
            return [sanitize(item) for item in value]
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        return str(value)

    return sanitize(row)


def _summary(object_type: str, row: Mapping[str, Any]) -> str:
    if row.get("description"):
        return str(row["description"])
    if object_type in {"packet", "flow"}:
        return (
            f"{row.get('protocol') or 'Network'} "
            f"{row.get('src_ip') or '—'}:{row.get('src_port') or '—'} → "
            f"{row.get('dst_ip') or '—'}:{row.get('dst_port') or '—'}"
        )
    if object_type == "host":
        return f"Observed host {row.get('ip') or row.get('host_id')}"
    if object_type == "process":
        return f"Observed process {row.get('process_name') or row.get('pid')}"
    return str(row.get("title") or row.get("event_type") or row.get("label") or object_type.title())


def _event_spec(object_type: str, row: Mapping[str, Any]) -> tuple[Any, str, str, str]:
    specs = {
        "packet": (row.get("epoch") or row.get("timestamp"), f"Packet #{row.get('packet_id')}", "INFO", "PACKET_BUFFER"),
        "flow": (row.get("start_time"), f"{row.get('protocol') or 'Flow'} flow", "INFO", "FLOW_ENGINE"),
        "host": (row.get("first_seen"), str(row.get("ip") or row.get("host_id")), "INFO", "HOST_INTELLIGENCE"),
        "process": (row.get("first_seen") or row.get("create_time"), str(row.get("process_name") or row.get("process_id")), "INFO", "PROCESS_INTELLIGENCE"),
        "event": (row.get("created_at") or row.get("timestamp"), str(row.get("event_type") or row.get("event_id")), str(row.get("severity") or "INFO"), "SECURITY_EVENTS"),
        "detection": (row.get("timestamp"), str(row.get("rule_id") or row.get("kind") or row.get("detection_id")), str(row.get("severity") or "INFO"), "DETECTION_ENGINE"),
        "alert": (row.get("created_at") or row.get("updated_at"), str(row.get("event_type") or row.get("alert_id")), str(row.get("severity") or "INFO"), "ALERT_MANAGER"),
        "incident": (row.get("created_at") or row.get("updated_at"), str(row.get("title") or row.get("incident_id")), str(row.get("severity") or "INFO"), "INCIDENT_MANAGER"),
        "case": (row.get("created_at") or row.get("updated_at"), str(row.get("title") or row.get("case_id")), str(row.get("priority") or "INFO"), "CASE_MANAGER"),
        "evidence": (row.get("created_at"), str(row.get("label") or f"{row.get('kind', 'evidence')}:{row.get('ref_id', '—')}"), "INFO", "CASE_MANAGER"),
    }
    return specs[object_type]


def _source_rows(sources: investigation_graph.GraphSources) -> Iterable[tuple[str, Mapping[str, Any], str]]:
    fields = {
        "packet": (sources.packets, "packet_id"),
        "flow": (sources.flows, "flow_id"),
        "host": (sources.hosts, "host_id"),
        "process": (sources.processes, "process_id"),
        "event": (sources.events, "event_id"),
        "detection": (sources.detections, "detection_id"),
        "alert": (sources.alerts, "alert_id"),
        "incident": (sources.incidents, "incident_id"),
        "case": (sources.cases, "case_id"),
    }
    for object_type, (rows, id_field) in fields.items():
        for row in rows:
            yield object_type, row, id_field
        if object_type == "case":
            for case in rows:
                for evidence in case.get("evidence") or []:
                    yield "evidence", evidence, "evidence_id"


def project_timeline(
    sources: investigation_graph.GraphSources,
    *,
    start: Any = None,
    end: Any = None,
    focus_id: str | None = None,
    object_type: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    limit: int = DEFAULT_LIMIT,
    offset: int = 0,
    **object_filters: Any,
) -> dict[str, Any]:
    limit = max(1, min(int(limit), MAX_LIMIT))
    offset = max(0, min(int(offset), MAX_OFFSET))
    warnings: dict[tuple[str, str, str | None], TimelineWarning] = {}

    def warn(code: str, message: str, object_id: str | None = None) -> None:
        if len(warnings) < MAX_WARNINGS:
            warnings.setdefault((code, message, object_id), TimelineWarning(code, message, object_id))

    start_epoch = parse_timestamp(start)[0] if start not in (None, "") else None
    end_epoch = parse_timestamp(end)[0] if end not in (None, "") else None
    if start_epoch is not None and end_epoch is not None and start_epoch > end_epoch:
        raise ValueError("start must be less than or equal to end")
    requested_type = str(object_type or "").lower() or None
    if requested_type and requested_type not in investigation_graph.FOCUS_PARAMETERS:
        # FOCUS_PARAMETERS includes *_id names, not types.
        supported_types = {name[:-3] for name in investigation_graph.FOCUS_PARAMETERS}
        if requested_type not in supported_types:
            raise ValueError(f"unsupported object_type: {requested_type}")
    severity_filter = str(severity or "").upper() or None
    source_filter = str(source or "").upper() or None

    graph = investigation_graph.project_graph(sources, max_nodes=10_000, max_edges=30_000)
    node_map = {node["id"]: node for node in graph["nodes"]}
    relations: dict[str, list[dict[str, str]]] = {}
    for edge in graph["edges"]:
        relations.setdefault(edge["source"], []).append({
            "object_id": edge["target"], "relation": edge["relation"], "direction": "outgoing",
        })
        relations.setdefault(edge["target"], []).append({
            "object_id": edge["source"], "relation": edge["relation"], "direction": "incoming",
        })

    events: list[TimelineEvent] = []
    for current_type, row, id_field in _source_rows(sources):
        raw_id = row.get(id_field)
        if raw_id in (None, ""):
            warn("MISSING_OBJECT", f"{current_type.title()} has no stable {id_field}")
            continue
        reference = ObjectReference(current_type, str(raw_id), str(raw_id))
        try:
            raw_timestamp, title, item_severity, item_source = _event_spec(current_type, row)
            timestamp_epoch, timestamp_text, timestamp_precision = _parse_timestamp_info(raw_timestamp)
        except ValueError as error:
            code = "MISSING_TIMESTAMP" if "missing" in str(error) else "INVALID_TIMESTAMP"
            warn(code, str(error), reference.node_id)
            continue
        related = tuple(sorted(
            relations.get(reference.node_id, []),
            key=lambda item: (item["object_id"], item["relation"], item["direction"]),
        ))
        events.append(TimelineEvent(
            timeline_id=f"timeline:{reference.node_id}",
            timestamp=timestamp_text,
            timestamp_epoch=timestamp_epoch,
            timestamp_precision=timestamp_precision,
            object_type=current_type,
            object_id=reference.node_id,
            title=title,
            summary=_summary(current_type, row),
            severity=normalize_severity(item_severity),
            source=item_source,
            metadata=_safe_metadata(row),
            related_objects=related,
        ))

    events.sort(key=lambda item: (item.timestamp_epoch, item.object_type, item.object_id))
    canonical_focus = None
    focus_related: set[str] = set()
    focus_event = None
    if focus_id:
        focus_type, focus_value = parse_node_id(focus_id)
        canonical_focus = f"{focus_type}:{focus_value}"
        focus_event = next((item for item in events if item.object_id == canonical_focus), None)
        if focus_event is None:
            warn("STALE_OBJECT", f"Focus object {canonical_focus} is unavailable", canonical_focus)
        else:
            focus_related = {item["object_id"] for item in focus_event.related_objects}
            focus_related.add(canonical_focus)
            lower = focus_event.timestamp_epoch - DEFAULT_FOCUS_WINDOW_SECONDS
            upper = focus_event.timestamp_epoch + DEFAULT_FOCUS_WINDOW_SECONDS
            if start_epoch is not None:
                lower = max(lower, start_epoch)
            if end_epoch is not None:
                upper = min(upper, end_epoch)
            if upper - lower > MAX_FOCUS_SPAN_SECONDS:
                midpoint = focus_event.timestamp_epoch
                lower, upper = midpoint - MAX_FOCUS_SPAN_SECONDS / 2, midpoint + MAX_FOCUS_SPAN_SECONDS / 2
                warn("TIMELINE_DATA_LIMITED", "Focus window was limited to 24 hours", canonical_focus)
            events = [
                item for item in events
                if lower <= item.timestamp_epoch <= upper or item.object_id in focus_related
            ]
            if not focus_event.related_objects:
                warn("MISSING_RELATION", "Focus object has no confirmed timeline relations", canonical_focus)

    if start_epoch is not None:
        events = [item for item in events if item.timestamp_epoch >= start_epoch or item.object_id in focus_related]
    if end_epoch is not None:
        events = [item for item in events if item.timestamp_epoch <= end_epoch or item.object_id in focus_related]
    if requested_type:
        events = [item for item in events if item.object_type == requested_type]
    if severity_filter:
        events = [item for item in events if item.severity == severity_filter]
    if source_filter:
        events = [item for item in events if item.source == source_filter]

    explicit_ids = {
        f"{name[:-3]}:{value}"
        for name in OBJECT_FILTERS
        if (value := object_filters.get(name)) not in (None, "")
    }
    if explicit_ids:
        events = [item for item in events if item.object_id in explicit_ids]

    total = len(events)
    page = events[offset:offset + limit]
    if offset + limit < total:
        warn("TIMELINE_TRUNCATED", f"Returned {len(page)} of {total} matching timeline events")
    if any(len(rows) >= investigation_graph.MAX_SOURCE_ITEMS for rows in (
        sources.packets, sources.flows, sources.hosts, sources.processes,
        sources.events, sources.detections, sources.alerts, sources.incidents,
    )):
        warn("TIMELINE_DATA_LIMITED", "One or more source snapshots reached their bounded retention limit")

    return {
        "events": [item.to_dict() for item in page],
        "focus_id": canonical_focus,
        "range": {"start": start_epoch, "end": end_epoch},
        "pagination": {
            "limit": limit, "offset": offset, "returned": len(page),
            "total": total, "has_more": offset + len(page) < total,
        },
        "warnings": [
            item.to_dict()
            for item in sorted(warnings.values(), key=lambda value: (value.code, value.object_id or "", value.message))
        ],
    }


def build_timeline(**parameters: Any) -> dict[str, Any]:
    try:
        return project_timeline(investigation_graph.load_sources(), **parameters)
    except (TypeError, ValueError):
        raise
    except Exception:
        LOGGER.exception("Investigation Timeline source failure")
        return {
            "events": [],
            "focus_id": parameters.get("focus_id"),
            "range": {"start": None, "end": None},
            "pagination": {
                "limit": min(MAX_LIMIT, max(1, int(parameters.get("limit", DEFAULT_LIMIT)))),
                "offset": max(0, int(parameters.get("offset", 0))),
                "returned": 0, "total": 0, "has_more": False,
            },
            "warnings": [TimelineWarning(
                "TIMELINE_SOURCE_UNAVAILABLE", "Timeline sources could not be loaded",
                parameters.get("focus_id"),
            ).to_dict()],
        }