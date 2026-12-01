"""Versioned configuration loader with safe defaults and lightweight migration."""
import json
from pathlib import Path

CONFIG_VERSION = 13
DEFAULT_CONFIG = {
    "config_version": CONFIG_VERSION,
    "baseline": {"warmup_flows": 20, "min_observations": 3},
    "server_profiles": [],
    "privacy": {"store_payload": False, "store_process_executable": True, "redact_sensitive_fields": True},
    "process": {"cache_ttl_seconds": 2.0, "max_history": 5000},
    "sqlite": {"enabled": True, "path": "network_analyzer.db"},
    "correlation": {
        "enabled": True,
        "window_seconds": 120,
        "cooldown_seconds": 300,
        "min_indicators": 2,
        "min_categories": 1,
        "max_groups": 5000,
        "max_events_per_group": 50,
    },
    "investigation": {
        "enabled": True,
        "max_flows_per_case": 500,
        "max_events_per_case": 500,
        "payload_storage": False
    },
    "evidence": {
        "include_pcap_reference": True,
        "include_hashes": True
    },
    "risk_engine": {
        "enabled": True,
        "high_priority_threshold": 70,
        "critical_threshold": 90,
    },
    "performance": {
        "enabled": True,
        "memory_telemetry": True,
        "max_recent_latency": 500,
    },
    "audit": {
        "enabled": True,
        "path": "network_analyzer_audit.jsonl",
    },
    "api": {
        "enabled": False,
        "host": "127.0.0.1",
        "port": 8765,
    },
    "integrations": {
        "webhook": {
            "enabled": False,
            "url": "",
            "timeout_seconds": 3,
        }
    },
    "detection_rules": [
        {"id": "RULE_HIGH_RISK_EVENT", "enabled": True, "match": {"risk_min": 70}, "severity": "HIGH", "description": "Observed event has high defensive triage priority"},
        {"id": "RULE_RELIABILITY_INDICATOR", "enabled": True, "match": {"protocol": "TCP", "retransmissions_min": 3}, "severity": "LOW", "description": "TCP flow has repeated retransmission indicators"},
        {"id": "RULE_DUP_ACK_INDICATOR", "enabled": True, "match": {"protocol": "TCP", "duplicate_acks_min": 3}, "severity": "LOW", "description": "TCP flow has repeated duplicate ACK indicators"},
        {"id": "RULE_NEW_EXTERNAL_PORT", "enabled": True, "match": {"new_flow": True, "external": True}, "severity": "LOW", "description": "A new externally observed flow was created"}
    ],
    "topology": {"max_flows": 5000},
    "feature_pipeline": {"enabled": True, "max_history": 5000},
    "advanced_intelligence": {
        "rule_builder": True,
        "playbooks": True,
        "flow_diff_max_items": 5000,
        "sensor_registry": True,
        "sensor_stale_seconds": 60,
    },
    "capture_pipeline": {
        "enabled": True,
        "queue_maxsize": 50000,
        "workers": 4,
        "drop_when_full": True,
    },
    "soc_ui": {
        "enabled": True,
        "refresh_seconds": 3,
        "max_rows": 200,
    },
    "flow_gc": {
        "enabled": True,
        "idle_timeout_seconds": 300,
        "interval_seconds": 30,
        "max_remove_per_cycle": 5000,
    },
    "central_soc": {
        "enabled": True,
        "forward_events": False,
        "url": "",
        "token": "",
        "timeout_seconds": 2.0,
        "max_events": 10000,
        "max_flows": 10000,
        "correlation_window_seconds": 120,
        "ingest_max_bytes": 1048576,
    },
    "behavioral_baseline": {
        "bucket_seconds": 60,
        "warmup_buckets": 10,
        "min_observations": 3,
        "rate_multiplier": 3.0,
        "detect_new_values": True,
        "max_entities": 5000,
        "max_history_buckets": 1440,
        "alert_cooldown_seconds": 300
    },
}


def load_config(path="config.json"):
    p = Path(path)
    if not p.exists():
        return json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return json.loads(json.dumps(DEFAULT_CONFIG))
    if not isinstance(data, dict):
        return json.loads(json.dumps(DEFAULT_CONFIG))
    merged = json.loads(json.dumps(DEFAULT_CONFIG))

    def deep_merge(target, source):
        for key, value in source.items():
            if isinstance(value, dict) and isinstance(target.get(key), dict):
                deep_merge(target[key], value)
            else:
                target[key] = value
        return target

    deep_merge(merged, data)
    merged["config_version"] = CONFIG_VERSION
    return merged


def save_config(config, path="config.json"):
    data = json.loads(json.dumps(config))
    data["config_version"] = CONFIG_VERSION
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path
