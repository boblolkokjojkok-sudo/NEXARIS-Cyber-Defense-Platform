from __future__ import annotations

import time

import alert_manager
import process_intelligence
import state
from security import detection_pipeline
from security_events import create_event


def test_process_id_is_stable_for_process_lifetime():
    info = {"pid": 1234, "create_time": 1700000000.25}
    first = process_intelligence.process_id_from_info(info, sensor_id="sensor-a")
    second = process_intelligence.process_id_from_info(dict(info), sensor_id="sensor-a")
    assert first == second
    assert first.startswith("sensor-a:")
    assert process_intelligence.process_id_from_info(info, sensor_id="sensor-b") != first
    assert process_intelligence.process_id_from_info({"pid": 1234, "create_time": 1700000001}, "sensor-a") != first


def test_event_contract_has_separate_flow_detection_and_deduplication_ids():
    event = create_event(
        "RULE_INDICATOR",
        "LOW",
        "contract",
        flow_id="flow-1",
        detection_id="detection-1",
        rule_id="RULE-1",
    )
    assert event.flow_id == "flow-1"
    assert event.detection_id == "detection-1"
    assert event.rule_id == "RULE-1"
    assert event.deduplication_key
    assert event.deduplication_key != event.event_id


def test_detection_history_links_exact_event_and_flow(monkeypatch):
    state.reset_runtime()
    alert_manager.reset()
    detection_pipeline.reset()
    monkeypatch.setattr("audit_log.record", lambda *args, **kwargs: None)
    flow = {
        "flow_id": "flow-detection",
        "src_ip": "10.0.0.1",
        "src_port": 50000,
        "dst_ip": "10.0.0.2",
        "dst_port": 23,
        "protocol": "TCP",
        "packets": 1,
        "bytes": 100,
        "duration": 0.1,
        "start_time": time.time(),
    }
    findings = detection_pipeline.evaluate(flow, new_flow=True)
    assert findings
    history = detection_pipeline.snapshot(20)["history"]
    linked = [row for row in history if row.get("flow_id") == "flow-detection"]
    assert linked
    events = {event.event_id: event for event in state.security_events}
    for detection in linked:
        assert detection["detection_id"]
        assert detection["event_id"] in events
        assert events[detection["event_id"]].flow_id == "flow-detection"