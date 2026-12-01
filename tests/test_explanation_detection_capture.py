from __future__ import annotations

import rule_engine


def test_rule_engine_returns_exact_matched_conditions():
    original = rule_engine.rules()
    try:
        rule_engine.replace_rules([{
            "id": "RULE_TEST_CONDITIONS", "enabled": True,
            "match": {"protocol": "TCP", "new_flow": True, "risk_min": 40},
            "severity": "MEDIUM", "description": "test",
        }])
        matches = rule_engine.evaluate({
            "protocol": "TCP", "new_flow": True, "risk_score": 42,
            "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443,
        }, cooldown_seconds=0)
        conditions = matches[0]["matched_conditions"]
        assert [(row["field"], row["observed"], row["matched"]) for row in conditions] == [
            ("protocol", "TCP", True), ("new_flow", True, True), ("risk_min", 42, True),
        ]
    finally:
        rule_engine.replace_rules(original)
