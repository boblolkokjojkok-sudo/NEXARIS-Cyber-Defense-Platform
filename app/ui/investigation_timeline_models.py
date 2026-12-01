"""Typed presentation contract for Unified Investigation Timeline 2.0."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

from core.object_refs import SUPPORTED_OBJECT_TYPES


@dataclass(frozen=True, slots=True)
class TimelineRelatedObject:
    object_id: str
    relation: str
    direction: str


@dataclass(frozen=True, slots=True)
class TimelineItem:
    timeline_id: str
    timestamp: str
    timestamp_epoch: float
    object_type: str
    object_id: str
    title: str
    summary: str
    severity: str
    source: str
    metadata: Mapping[str, Any] = field(default_factory=dict)
    related_objects: tuple[TimelineRelatedObject, ...] = ()
    timestamp_precision: str = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class TimelineWarning:
    code: str
    message: str
    object_id: str | None = None


@dataclass(frozen=True, slots=True)
class TimelineResponse:
    events: tuple[TimelineItem, ...]
    focus_id: str | None
    range: Mapping[str, Any]
    pagination: Mapping[str, Any]
    warnings: tuple[TimelineWarning, ...]

    @classmethod
    def empty(cls) -> "TimelineResponse":
        return cls((), None, {"start": None, "end": None}, {
            "limit": 100, "offset": 0, "returned": 0, "total": 0, "has_more": False,
        }, ())

    @classmethod
    def from_dict(cls, payload: Any) -> "TimelineResponse":
        if not isinstance(payload, dict):
            raise ValueError("Timeline API response must be a JSON object")
        required = {"events", "focus_id", "range", "pagination", "warnings"}
        missing = required.difference(payload)
        if missing:
            raise ValueError("Timeline response is missing: " + ", ".join(sorted(missing)))
        if not isinstance(payload["events"], list) or not isinstance(payload["warnings"], list):
            raise ValueError("Timeline events/warnings must be arrays")
        if not isinstance(payload["range"], dict) or not isinstance(payload["pagination"], dict):
            raise ValueError("Timeline range/pagination is malformed")
        events = []
        seen = set()
        for raw in payload["events"]:
            if not isinstance(raw, dict):
                raise ValueError("Timeline event is malformed")
            event_required = {
                "timeline_id", "timestamp", "timestamp_epoch", "object_type",
                "object_id", "title", "summary", "severity", "source",
                "metadata", "related_objects",
            }
            if not event_required.issubset(raw):
                raise ValueError("Timeline event is incomplete")
            object_type = str(raw["object_type"]).lower()
            if object_type not in SUPPORTED_OBJECT_TYPES:
                raise ValueError(f"Unsupported timeline object type: {object_type}")
            timeline_id = str(raw["timeline_id"])
            if timeline_id in seen:
                raise ValueError(f"Duplicate timeline_id: {timeline_id}")
            seen.add(timeline_id)
            related = tuple(
                TimelineRelatedObject(
                    str(item.get("object_id") or ""),
                    str(item.get("relation") or ""),
                    str(item.get("direction") or ""),
                )
                for item in raw["related_objects"]
                if isinstance(item, dict) and item.get("object_id")
            )
            events.append(TimelineItem(
                timeline_id=timeline_id,
                timestamp=str(raw["timestamp"]),
                timestamp_epoch=float(raw["timestamp_epoch"]),
                object_type=object_type,
                object_id=str(raw["object_id"]),
                title=str(raw["title"]),
                summary=str(raw["summary"]),
                severity=str(raw["severity"]).upper(),
                source=str(raw["source"]).upper(),
                metadata=dict(raw["metadata"]) if isinstance(raw["metadata"], dict) else {},
                related_objects=related,
                timestamp_precision=str(raw.get("timestamp_precision") or "UNKNOWN").upper(),
            ))
        if events != sorted(events, key=lambda item: (item.timestamp_epoch, item.object_type, item.object_id)):
            raise ValueError("Timeline events are not deterministically sorted")
        warnings = tuple(
            TimelineWarning(
                str(item.get("code") or "TIMELINE_WARNING"),
                str(item.get("message") or item.get("code") or "Timeline warning"),
                str(item["object_id"]) if item.get("object_id") is not None else None,
            )
            for item in payload["warnings"] if isinstance(item, dict)
        )
        return cls(
            tuple(events),
            str(payload["focus_id"]) if payload.get("focus_id") else None,
            dict(payload["range"]), dict(payload["pagination"]), warnings,
        )
