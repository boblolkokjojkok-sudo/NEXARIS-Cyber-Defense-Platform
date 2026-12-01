"""Declarative defensive detection rules.

Rules operate only on observed metadata. A match is an observation/indicator,
not a claim that an attack occurred.
"""
from collections import deque
import time
import threading

import config_manager

_lock = threading.Lock()
_rules = []
_recent = {}
_history = deque(maxlen=1000)

DEFAULT_RULES = [
    {"id": "RULE_HIGH_RISK_EVENT", "enabled": True, "match": {"risk_min": 70}, "severity": "HIGH", "description": "Observed event has high defensive triage priority"},
    {"id": "RULE_RELIABILITY_INDICATOR", "enabled": True, "match": {"protocol": "TCP", "retransmissions_min": 3}, "severity": "LOW", "description": "TCP flow has repeated retransmission indicators"},
    {"id": "RULE_DUP_ACK_INDICATOR", "enabled": True, "match": {"protocol": "TCP", "duplicate_acks_min": 3}, "severity": "LOW", "description": "TCP flow has repeated duplicate ACK indicators"},
    {"id": "RULE_NEW_EXTERNAL_PORT", "enabled": True, "match": {"new_flow": True, "external": True}, "severity": "LOW", "description": "A new externally observed flow was created"},
]


def reset():
    with _lock:
        _rules.clear()
        _recent.clear()
        _history.clear()
    load()


def load(path="config.json"):
    cfg = config_manager.load_config(path)
    rules = cfg.get("detection_rules", DEFAULT_RULES)
    if not isinstance(rules, list):
        rules = DEFAULT_RULES
    with _lock:
        _rules.extend([dict(r) for r in rules if isinstance(r, dict) and r.get("enabled", True)])
    return list(_rules)


def rules():
    with _lock:
        return [dict(r) for r in _rules]


def _get(obj, name, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _match(match, data):
    protocol = str(_get(data, "protocol", "")).upper()
    if "event_type" in match and _get(data, "event_type") not in set(match["event_type"] if isinstance(match["event_type"], list) else [match["event_type"]]):
        return False
    if "severity" in match and str(_get(data, "severity", "")).upper() != str(match["severity"]).upper():
        return False
    if "protocol" in match and protocol != str(match["protocol"]).upper():
        return False
    if "port" in match and int(match["port"]) not in (int(_get(data, "src_port", 0) or 0), int(_get(data, "dst_port", 0) or 0)):
        return False
    if "risk_min" in match and int(_get(data, "risk_score", 0) or 0) < int(match["risk_min"]):
        return False
    if "retransmissions_min" in match and int(_get(data, "retransmissions", 0) or 0) < int(match["retransmissions_min"]):
        return False
    if "duplicate_acks_min" in match and int(_get(data, "duplicate_acks", 0) or 0) < int(match["duplicate_acks_min"]):
        return False
    if "new_flow" in match and bool(_get(data, "new_flow", False)) != bool(match["new_flow"]):
        return False
    if "external" in match and bool(_get(data, "external", False)) != bool(match["external"]):
        return False
    return True


def _matched_conditions(match, data):
    """Capture the exact declarative conditions and values used at match time."""
    operators = {
        "event_type": "in", "severity": "equals", "protocol": "equals",
        "port": "contains", "risk_min": "greater_than_or_equal",
        "retransmissions_min": "greater_than_or_equal",
        "duplicate_acks_min": "greater_than_or_equal",
        "new_flow": "equals", "external": "equals",
    }
    observed_fields = {
        "event_type": "event_type", "severity": "severity", "protocol": "protocol",
        "risk_min": "risk_score", "retransmissions_min": "retransmissions",
        "duplicate_acks_min": "duplicate_acks", "new_flow": "new_flow",
        "external": "external",
    }
    output = []
    for field, expected in match.items():
        observed = (
            [_get(data, "src_port"), _get(data, "dst_port")]
            if field == "port" else _get(data, observed_fields.get(field, field))
        )
        output.append({
            "condition_id": field,
            "field": field,
            "operator": operators.get(field, "equals"),
            "expected": expected,
            "observed": observed,
            "matched": True,
        })
    return output


def evaluate(data, cooldown_seconds=300):
    """Return matching rule metadata with bounded cooldown deduplication."""
    now = time.time()
    matched = []
    with _lock:
        for rule in _rules:
            if not _match(rule.get("match", {}), data):
                continue
            key = (rule.get("id", "RULE"), _get(data, "src_ip"), _get(data, "dst_ip"), _get(data, "dst_port"), _get(data, "event_type"))
            if now - _recent.get(key, 0) < cooldown_seconds:
                continue
            _recent[key] = now
            item = {
                "rule_id": rule.get("id", "RULE"),
                "severity": rule.get("severity", "LOW"),
                "description": rule.get("description", "Rule matched observed metadata"),
                "matched_conditions": _matched_conditions(rule.get("match", {}), data),
            }
            matched.append(item)
            _history.append({"timestamp": now, **item, "source_ip": _get(data, "src_ip"), "destination_ip": _get(data, "dst_ip")})
        if len(_recent) > 5000:
            cutoff = now - max(60, cooldown_seconds)
            for key, ts in list(_recent.items()):
                if ts < cutoff:
                    _recent.pop(key, None)
    return matched


def replace_rules(rules):
    with _lock:
        _rules.clear()
        _rules.extend([dict(r) for r in rules if isinstance(r, dict) and r.get("id")])
    return list(_rules)

def recent(limit=100):
    with _lock:
        return list(_history)[-int(limit):][::-1]
