from core.contracts import (
    EVENT_SCHEMA_VERSION,
    PLATFORM_VERSION,
    PRODUCT_FULL_NAME,
    normalize_severity,
    platform_snapshot,
    severity_rank,
)
from security_events import create_event, event_to_dict


def test_platform_contract():
    data = platform_snapshot()
    assert data["product"] == "NEXARIS"
    assert data["name"] == PRODUCT_FULL_NAME
    assert data["version"] == PLATFORM_VERSION
    assert data["event_schema"] == EVENT_SCHEMA_VERSION
    assert data["mode"] == "defensive"


def test_severity_contract():
    assert normalize_severity("medium") == "MEDIUM"
    assert normalize_severity("unknown") == "INFO"
    assert severity_rank("HIGH") > severity_rank("LOW")


def test_security_event_contract():
    event = create_event("Test Event", "medium", "contract test")
    data = event_to_dict(event)
    assert data["event_id"]
    assert data["schema_version"] == EVENT_SCHEMA_VERSION
    assert data["severity"] == "MEDIUM"
