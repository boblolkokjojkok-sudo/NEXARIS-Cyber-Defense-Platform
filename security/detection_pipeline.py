"""Detection Engine 2.0 orchestration layer.

Packet/flow metadata enters here; detectors emit bounded observations that are
converted into the existing NEXARIS SecurityEvent pipeline.
"""
from __future__ import annotations

import threading
import time
import copy
from collections import deque
from uuid import uuid4

import detection_rules
import mitre_attack
import state
from core import evidence as evidence_contract
from security import anomalies, context, indicators
from security_events import add_event, create_event

_lock = threading.Lock()
_started = time.time()
_counts = {"rule": 0, "anomaly": 0, "indicator": 0, "context": 0}
_history = deque(maxlen=500)
_cooldowns: dict[tuple, float] = {}
_rules_loaded = False

_OBSERVED_FIELDS = (
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "packets",
    "bytes", "duration", "packet_rate", "byte_rate", "retransmissions",
    "duplicate_acks", "new_flow", "external", "flow_id", "process_id",
    "process_name", "pid", "application", "sni", "tls_version", "dns_name",
)


def _emit(finding: dict, flow: dict) -> None:
    kind = str(finding.get("kind", "NETWORK_DETECTION"))
    category = "rule" if kind == "RULE_INDICATOR" else "anomaly" if kind == "NETWORK_ANOMALY" else "indicator" if kind == "NETWORK_INDICATOR" else "context"
    rule_id = str(finding.get("rule_id", kind))
    classification = evidence_contract.classify_detection(category, finding.get("matched_conditions"))
    finding.setdefault("evidence_class", classification["evidence_class"])
    finding.setdefault("confidence", classification["confidence"])
    finding.setdefault("mitre", mitre_attack.lookup(rule_id))
    key = (rule_id, flow.get("src_ip"), flow.get("dst_ip"), flow.get("dst_port"))
    now = time.time()
    with _lock:
        previous = _cooldowns.get(key, 0.0)
        if now - previous < 120.0:
            return
        _cooldowns[key] = now
        _counts[category] = _counts.get(category, 0) + 1
    detection_id = uuid4().hex
    evidence = list(finding.get("evidence", []))
    evidence.extend([f"detection_engine=2.0", f"rule_id={rule_id}"])
    event = create_event(
        kind,
        finding.get("severity", "INFO"),
        finding.get("description", "Observed network detection metadata"),
        source_ip=flow.get("src_ip"),
        destination_ip=flow.get("dst_ip"),
        source_port=flow.get("src_port"),
        destination_port=flow.get("dst_port"),
        evidence=evidence,
        flow_id=flow.get("flow_id"),
        detection_id=detection_id,
        rule_id=rule_id,
    )
    created = add_event(event)
    event_id = event.event_id
    if not created:
        with state.security_lock:
            existing = next((
                item for item in reversed(state.security_events)
                if getattr(item, "deduplication_key", None) == event.deduplication_key
            ), None)
        if existing is not None:
            event_id = existing.event_id
    record = {
        "timestamp": now,
        "detection_id": detection_id,
        "event_id": event_id,
        "flow_id": flow.get("flow_id"),
        "category": category,
        **finding,
        "rule_id": rule_id,
        "source_ip": flow.get("src_ip"),
        "destination_ip": flow.get("dst_ip"),
        "matched_conditions": list(finding.get("matched_conditions") or []),
        "observed_values": {
            key: flow.get(key)
            for key in _OBSERVED_FIELDS
            if flow.get(key) not in (None, "")
        },
    }
    with _lock:
        _history.append(record)


def _ensure_rules_loaded() -> None:
    global _rules_loaded
    if _rules_loaded:
        return
    import rule_engine
    rule_engine.reset()
    _rules_loaded = True


def evaluate(flow: dict, *, new_flow: bool = False) -> list[dict]:
    if not flow:
        return []
    _ensure_rules_loaded()
    data = context.build_flow_context(flow, new_flow=new_flow)
    findings = []

    # Reuse the existing declarative engine without emitting duplicate events.
    import rule_engine
    matches = rule_engine.evaluate(data)
    for match in matches:
        finding = {
            "kind": "RULE_INDICATOR",
            "severity": match.get("severity", "LOW"),
            "rule_id": match.get("rule_id", "RULE"),
            "description": match.get("description", "Rule matched observed metadata"),
            "evidence": [f"protocol={data.get('protocol')}", f"flow_id={data.get('flow_id')}"],
            "matched_conditions": list(match.get("matched_conditions") or []),
        }
        findings.append(finding)
        _emit(finding, data)

    for detector in (anomalies.detect, indicators.detect):
        for finding in detector(data, new_flow=new_flow):
            findings.append(finding)
            _emit(finding, data)
    return findings


def snapshot(limit: int = 100) -> dict:
    with _lock:
        history = copy.deepcopy(list(_history)[-max(1, int(limit)):][::-1])
        for row in history:
            stored = row.get("mitre")
            rule_id = row.get("rule_id")
            if str(rule_id or "").upper() == "CORRELATED" and isinstance(stored, dict):
                current = mitre_attack.for_correlation(stored.get("contributing_rule_ids", []))
            else:
                current = mitre_attack.lookup(rule_id)
            if isinstance(stored, dict) and stored != current:
                current["historical_mapping"] = stored
                current["mapping_revalidated"] = True
            row["mitre"] = current
        return {
            "engine": "Detection Engine 2.0",
            "uptime_seconds": max(0.0, time.time() - _started),
            "counts": dict(_counts),
            "history": history,
            "cooldown_entries": len(_cooldowns),
            "evidence": evidence_contract.summarize(history),
            "mitre": mitre_attack.summarize(history),
        }


def reset() -> None:
    global _started, _rules_loaded
    with _lock:
        _started = time.time()
        for key in _counts:
            _counts[key] = 0
        _history.clear()
        _cooldowns.clear()
        _rules_loaded = False
