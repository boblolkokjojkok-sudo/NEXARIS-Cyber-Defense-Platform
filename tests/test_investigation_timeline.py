from __future__ import annotations

from datetime import date, datetime, timezone
import time

import pytest

import investigation_timeline as timeline
from investigation_graph import GraphSources
from tests.test_investigation_graph import graph_sources


def timeline_sources():
    data = graph_sources()
    base = 1_700_000_000.0
    data.packets[0].update({"epoch": base + 1, "timestamp": "2023-11-14 22:13:21.000"})
    data.flows[0].update({"start_time": base + 2, "last_seen": base + 20})
    data.hosts[0]["first_seen"] = base + 3; data.hosts[1]["first_seen"] = base + 4
    data.processes[0]["first_seen"] = base + 5
    data.events[0].update({"created_at": base + 6, "timestamp": "22:13:26", "description": "Observed event"})
    data.detections[0].update({"timestamp": base + 7, "kind": "RULE_INDICATOR"})
    data.alerts[0].update({"created_at": base + 8, "updated_at": base + 18})
    data.incidents[0].update({"created_at": base + 9, "updated_at": base + 19})
    data.cases[0].update({"created_at": base + 10, "updated_at": base + 20})
    data.cases[0]["evidence"][0]["created_at"] = base + 11
    return data


@pytest.mark.parametrize("value", [
    1_700_000_000, 1_700_000_000.25, "1700000000.5",
    datetime(2023, 11, 14, tzinfo=timezone.utc),
    "2023-11-14T22:13:20Z", "2023-11-14T22:13:20+02:00",
    "2023-11-14 22:13:20.123",
])
def test_timestamp_formats_are_safe(value):
    epoch, text = timeline.parse_timestamp(value)
    assert epoch > 0
    assert text


def test_time_only_requires_explicit_date():
    with pytest.raises(ValueError, match="explicit date"):
        timeline.parse_timestamp("22:13:20")
    epoch, text = timeline.parse_timestamp("22:13:20", clock_date=date(2023, 11, 14))
    assert epoch == datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc).timestamp()
    assert text == "22:13:20"


def test_time_only_midnight_does_not_roll_into_another_date():
    first, _, precision_first = timeline._parse_timestamp_info("23:59:59", clock_date=date(2023, 11, 14))
    second, _, precision_second = timeline._parse_timestamp_info("00:00:01", clock_date=date(2023, 11, 15))
    assert second > first
    assert precision_first == precision_second == "TIME_ONLY"


@pytest.mark.parametrize("value", [None, "", "not-a-time", -1, 0])
def test_invalid_timestamps(value):
    with pytest.raises(ValueError):
        timeline.parse_timestamp(value)


def test_all_real_object_types_and_stable_ids():
    result = timeline.project_timeline(timeline_sources(), limit=1000)
    types = {item["object_type"] for item in result["events"]}
    assert types == {"packet", "flow", "host", "process", "event", "detection", "alert", "incident", "case", "evidence"}
    assert all(item["timeline_id"] == f"timeline:{item['object_id']}" for item in result["events"])
    assert all(not item["object_id"].startswith("audit:") for item in result["events"])


def test_sorting_is_ascending_and_deterministic():
    first = timeline.project_timeline(timeline_sources(), limit=1000)
    second = timeline.project_timeline(timeline_sources(), limit=1000)
    assert first == second
    keys = [(item["timestamp_epoch"], item["object_type"], item["object_id"]) for item in first["events"]]
    assert keys == sorted(keys)


def test_confirmed_relationships_only():
    result = timeline.project_timeline(timeline_sources(), event_id="event-1")
    event = result["events"][0]
    related = {(item["object_id"], item["relation"]) for item in event["related_objects"]}
    assert ("flow:flow-1", "FLOW_EVENT") in related
    assert ("detection:detection-1", "EVENT_DETECTION") in related
    assert ("alert:alert-1", "EVENT_ALERT") in related


def test_filters_range_severity_type_source_and_exact_id():
    data = timeline_sources()
    assert len(timeline.project_timeline(data, object_type="event")["events"]) == 1
    assert len(timeline.project_timeline(data, severity="HIGH")["events"]) == 2
    assert len(timeline.project_timeline(data, source="PACKET_BUFFER")["events"]) == 1
    assert timeline.project_timeline(data, start=1_700_000_006, end=1_700_000_007)["pagination"]["total"] == 2
    exact = timeline.project_timeline(data, case_id="CASE-1")
    assert [item["object_id"] for item in exact["events"]] == ["case:CASE-1"]


def test_focus_contains_object_relations_and_bounded_context():
    data = timeline_sources()
    data.hosts.append({"host_id": "far", "ip": "10.9.9.9", "first_seen": 1_700_100_000})
    result = timeline.project_timeline(data, focus_id="event:event-1", limit=1000)
    ids = {item["object_id"] for item in result["events"]}
    assert "event:event-1" in ids
    assert {"flow:flow-1", "detection:detection-1", "alert:alert-1"} <= ids
    assert "host:far" not in ids


def test_pagination_limits_and_truncation_warning():
    data = GraphSources(hosts=[
        {"host_id": f"host-{index}", "ip": f"10.0.{index // 250}.{index % 250 + 1}", "first_seen": 1_700_000_000 + index}
        for index in range(1200)
    ])
    first = timeline.project_timeline(data, limit=100, offset=0)
    second = timeline.project_timeline(data, limit=100, offset=100)
    assert len(first["events"]) == len(second["events"]) == 100
    assert first["events"][-1]["timestamp_epoch"] < second["events"][0]["timestamp_epoch"]
    assert first["pagination"]["has_more"]
    assert "TIMELINE_TRUNCATED" in {warning["code"] for warning in first["warnings"]}
    assert timeline.project_timeline(data, limit=9999)["pagination"]["limit"] == 1000


def test_missing_invalid_and_stale_warnings():
    data = timeline_sources()
    data.hosts.append({"host_id": "missing-time", "ip": "10.0.0.8"})
    data.processes.append({"process_id": "bad-time", "process_name": "bad", "first_seen": "nope"})
    result = timeline.project_timeline(data, focus_id="event:stale")
    codes = {warning["code"] for warning in result["warnings"]}
    assert {"MISSING_TIMESTAMP", "INVALID_TIMESTAMP", "STALE_OBJECT"} <= codes


def test_invalid_filters():
    with pytest.raises(ValueError):
        timeline.project_timeline(timeline_sources(), start=20, end=10)
    with pytest.raises(ValueError):
        timeline.project_timeline(timeline_sources(), object_type="audit")
    with pytest.raises(ValueError):
        timeline.project_timeline(timeline_sources(), focus_id="invalid")


@pytest.mark.parametrize("size", [100, 500, 1000, 5000])
def test_performance_and_bounded_output(size):
    data = GraphSources(hosts=[
        {"host_id": f"h-{index}", "ip": f"172.20.{(index // 250) % 250}.{index % 250 + 1}", "first_seen": 1_700_000_000 + index}
        for index in range(size)
    ])
    started = time.perf_counter()
    result = timeline.project_timeline(data, limit=1000)
    assert len(result["events"]) <= 1000
    assert time.perf_counter() - started < 3.0


def test_no_raw_packet_hex():
    data = timeline_sources(); data.packets[0]["raw_hex"] = "deadbeef"
    result = timeline.project_timeline(data, packet_id=1)
    assert "raw_hex" not in result["events"][0]["metadata"]


def test_recursive_sensitive_metadata_is_removed_case_insensitively():
    data = timeline_sources()
    data.packets[0]["nested"] = {
        "TLS": {"TOKEN": "secret", "safe": "ok", "session_token": "secret2"},
        "items": [{"password": "secret3", "value": 42}],
    }
    result = timeline.project_timeline(data, packet_id=1)
    nested = result["events"][0]["metadata"]["nested"]
    assert "TOKEN" not in nested["TLS"]
    assert nested["TLS"]["safe"] == "ok"
    assert "session_token" not in nested["TLS"]
    assert "password" not in nested["items"][0]
    assert nested["items"][0]["value"] == 42


def test_timestamp_precision_is_exposed():
    result = timeline.project_timeline(timeline_sources(), packet_id=1)
    packet = result["events"][0]
    assert packet["timestamp_precision"] == "EPOCH"
