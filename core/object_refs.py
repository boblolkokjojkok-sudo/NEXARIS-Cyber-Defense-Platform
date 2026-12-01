"""Typed references to existing NEXARIS investigation objects.

References identify objects already owned by the packet, flow, host, process,
detection, event, alert, incident, case, or evidence subsystems. They do not
create or persist domain objects.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


SUPPORTED_OBJECT_TYPES = frozenset({
    "packet",
    "flow",
    "host",
    "process",
    "event",
    "detection",
    "alert",
    "incident",
    "case",
    "evidence",
})


@dataclass(frozen=True, slots=True)
class ObjectReference:
    object_type: str
    object_id: str
    label: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object_type = str(self.object_type).strip().lower()
        object_id = str(self.object_id).strip()
        if object_type not in SUPPORTED_OBJECT_TYPES:
            raise ValueError(f"unsupported object type: {object_type or '<empty>'}")
        if not object_id:
            raise ValueError("object_id is required")
        object.__setattr__(self, "object_type", object_type)
        object.__setattr__(self, "object_id", object_id)
        object.__setattr__(self, "label", str(self.label or object_id))
        object.__setattr__(self, "metadata", dict(self.metadata or {}))

    @property
    def node_id(self) -> str:
        return f"{self.object_type}:{self.object_id}"

    def to_node(self, severity: str = "INFO") -> dict[str, Any]:
        return {
            "id": self.node_id,
            "type": self.object_type,
            "label": self.label,
            "metadata": dict(self.metadata),
            "severity": str(severity or "INFO").upper(),
        }


def parse_node_id(value: str) -> tuple[str, str]:
    """Parse and validate a canonical ``type:object_id`` graph identifier."""
    text = str(value or "").strip()
    object_type, separator, object_id = text.partition(":")
    object_type = object_type.lower()
    object_id = object_id.strip()
    if not separator or object_type not in SUPPORTED_OBJECT_TYPES or not object_id:
        raise ValueError(f"invalid focus_id: {text or '<empty>'}")
    return object_type, object_id


def node_id(object_type: str, object_id: Any) -> str:
    return ObjectReference(object_type, str(object_id), str(object_id)).node_id