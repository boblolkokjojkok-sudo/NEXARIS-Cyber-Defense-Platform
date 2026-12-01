"""Shared NEXARIS platform contracts and constants."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

PRODUCT_NAME = "NEXARIS"
PRODUCT_FULL_NAME = "NEXARIS Cyber Defense Platform"
PRODUCT_TAGLINE = "Observe. Detect. Investigate. Defend."
PLATFORM_VERSION = "48.9.38"
ENGINE_VERSION = "43.2"
EVENT_SCHEMA_VERSION = 2

SEVERITY_ORDER = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def normalize_severity(value: Any, default: str = "INFO") -> str:
    value = str(value or default).upper().strip()
    return value if value in SEVERITY_ORDER else default


def severity_rank(value: Any) -> int:
    return SEVERITY_ORDER.get(normalize_severity(value), 0)


def platform_snapshot() -> dict[str, Any]:
    """Return stable product metadata for UI/API/report consumers."""
    return {
        "product": PRODUCT_NAME,
        "name": PRODUCT_FULL_NAME,
        "tagline": PRODUCT_TAGLINE,
        "version": PLATFORM_VERSION,
        "network_engine": ENGINE_VERSION,
        "event_schema": EVENT_SCHEMA_VERSION,
        "mode": "defensive",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
