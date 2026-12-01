from __future__ import annotations

import copy
import time

import pytest

import investigation_explanation as explanation
from tests.test_investigation_graph import graph_sources


def sources():
    data = graph_sources()
    data.flows[0].update({"packets": 7, "bytes": 900, "duration": 2.5})
    data.events[0].update({
        "description": "Observed rule match", "rule_id": "RULE_TEST",
        "risk_score": 42, "risk_label": "MEDIUM",
        "risk_factors": ["severity=MEDIUM", "category=NETWORK"],
        "evidence": ["protocol=TCP", "destination_port=443"],
    })
    data.detections[0].update({
        "kind": "RULE_INDICATOR", "category": "rule",
        "description": "Observed rule match", "evidence": ["protocol=TCP"],
        "observed_values": {"protocol": "TCP", "dst_port": 443},
        "matched_conditions": [{
            "condition_id": "protocol", "field": "protocol", "operator": "equals",
            "expected": "TCP", "observed": "TCP", "matched": True,
        }],
    })
    data.alerts[0].update({"risk_score": 50, "risk_label": "MEDIUM"})
    data.incidents[0].update({"risk_score": 50, "risk_label": "MEDIUM"})
    return data


@pytest.mark.parametrize(("object_type", "object_id"), [
    ("event", "event-1"), ("detection", "detection-1"),
    ("alert", "alert-1"), ("incident", "incident-1"),
])
def test_supported_object_explanations(object_type, object_id):
    result = explanation.explain_sources(sources(), object_type=object_type, object_id=object_id)
    assert result["object"]["id"] == f"{object_type}:{object_id}"
    assert result["detection"]["rule_id"] == "RULE_TEST"
    assert result["explanation"]["completeness"] == "COMPLETE"
    assert result["matched_conditions"][0]["observed"] == "TCP"
    assert result["observed_values"]["dst_port"] == 443


def test_security_chain_and_integrations_are_real():
    result = explanation.explain_sources(sources(), object_type="event", object_id="event-1")
    ids = [row["id"] for row in result["security_chain"]]
    assert ids == [
        "detection:detection-1", "event:event-1", "alert:alert-1",
        "incident:incident-1", "case:CASE-1",
    ]
    evidence = {row["id"] for row in result["evidence"]}
    assert {"flow:flow-1", "host:host-1", "host:host-2", "process:local:process-1", "packet:1"} <= evidence


@pytest.mark.parametrize(("mutation", "code"), [
    (lambda s: s.detections.clear(), "MISSING_DETECTION"),
    (lambda s: s.events.clear(), "MISSING_EVENT"),
    (lambda s: s.flows.clear(), "MISSING_FLOW"),
    (lambda s: s.hosts.clear(), "MISSING_HOST"),
    (lambda s: s.processes.clear(), "MISSING_PROCESS"),
])
def test_missing_related_data_is_explicit(mutation, code):
    data = sources(); mutation(data)
    result = explanation.explain_sources(data, object_type="alert", object_id="alert-1")
    assert code in {warning["code"] for warning in result["warnings"]}


def test_missing_rule_conditions_risk_confidence_and_evidence():
    data = sources()
    data.detections[0].update({"rule_id": None, "matched_conditions": [], "evidence": [], "observed_values": {}})
    data.events[0].update({"rule_id": None, "risk_score": None, "evidence": []})
    data.alerts[0]["risk_score"] = None; data.incidents[0]["risk_score"] = None
    data.flows.clear(); data.packets.clear(); data.hosts.clear(); data.processes.clear()
    result = explanation.explain_sources(data, object_type="event", object_id="event-1")
    codes = {warning["code"] for warning in result["warnings"]}
    assert {"MISSING_RULE", "MISSING_MATCHED_CONDITIONS", "MISSING_RISK", "MISSING_CONFIDENCE"} <= codes
    assert result["explanation"]["completeness"] in {"PARTIAL", "LIMITED"}


def test_stale_and_empty_object():
    result = explanation.explain_sources(sources(), object_type="event", object_id="stale")
    assert result["detection"] is None
    assert result["explanation"]["completeness"] == "LIMITED"
    assert {"MISSING_EVENT", "STALE_OBJECT"} <= {warning["code"] for warning in result["warnings"]}


def test_unsupported_detection_type_warning():
    data = sources(); data.detections[0]["category"] = "future"
    result = explanation.explain_sources(data, object_type="detection", object_id="detection-1")
    assert "UNSUPPORTED_DETECTION_TYPE" in {warning["code"] for warning in result["warnings"]}


def test_baseline_novelty_uses_neutral_language():
    data = sources()
    data.events[0]["event_type"] = "NEW_SERVER_CLIENT"
    result = explanation.explain_sources(data, object_type="event", object_id="event-1")
    assert "previously unseen" in result["explanation"]["summary"]
    assert "malicious" not in result["explanation"]["summary"].lower()


def test_severity_chain_preserves_sources():
    data = sources()
    data.detections[0]["severity"] = "LOW"; data.events[0]["severity"] = "MEDIUM"
    data.alerts[0]["severity"] = "HIGH"; data.incidents[0]["severity"] = "CRITICAL"
    result = explanation.explain_sources(data, object_type="event", object_id="event-1")
    assert [row["severity"] for row in result["severity_chain"]] == ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def test_deterministic_and_does_not_mutate_sources():
    data = sources(); before = copy.deepcopy(data)
    first = explanation.explain_sources(data, object_type="event", object_id="event-1")
    second = explanation.explain_sources(data, object_type="event", object_id="event-1")
    assert first == second
    assert data == before


def test_sensitive_values_are_not_parsed_from_evidence():
    data = sources()
    data.detections[0]["evidence"] = ["token=secret", "raw_hex=deadbeef", "protocol=TCP"]
    result = explanation.explain_sources(data, object_type="event", object_id="event-1")
    assert "token" not in result["observed_values"]
    assert "raw_hex" not in result["observed_values"]


def test_invalid_focus_contract():
    with pytest.raises(ValueError):
        explanation.explain_sources(sources(), object_type="flow", object_id="flow-1")
    with pytest.raises(ValueError):
        explanation.explain_sources(sources(), object_type="event", object_id="")


def test_explanation_resolution_is_bounded_for_large_snapshots():
    data = sources()
    data.hosts.extend(
        {"host_id": f"decoy-{index}", "ip": f"172.20.{index // 250}.{index % 250 + 1}"}
        for index in range(1000)
    )
    data.flows.extend(
        {"flow_id": f"decoy-flow-{index}", "src_ip": "172.20.0.1", "dst_ip": "172.20.0.2"}
        for index in range(1000)
    )
    started = time.perf_counter()
    result = explanation.explain_sources(data, object_type="event", object_id="event-1")
    assert result["object"]["id"] == "event:event-1"
    assert time.perf_counter() - started < 1.0
