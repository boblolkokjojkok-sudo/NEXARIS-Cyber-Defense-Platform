"""Advanced defensive correlation engine.

Correlates already-observed SecurityEvent objects into investigation groups.
It never scans, probes, blocks, or labels an event as an attack.
"""
from __future__ import annotations

from collections import defaultdict
import threading
import time
import uuid

import config_manager
import state
from security_events import create_event, add_event

_lock = threading.RLock()
_last_run = 0.0
_group_cooldowns = {}
_stats = {
    "runs": 0,
    "groups_observed": 0,
    "correlations_created": 0,
    "indicators_correlated": 0,
}

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _cfg():
    cfg = config_manager.load_config().get("correlation", {})
    return {
        "window_seconds": max(15, int(cfg.get("window_seconds", 120))),
        "cooldown_seconds": max(15, int(cfg.get("cooldown_seconds", 300))),
        "min_indicators": max(2, int(cfg.get("min_indicators", 2))),
        "min_categories": max(1, int(cfg.get("min_categories", 1))),
        "max_groups": max(100, int(cfg.get("max_groups", 5000))),
        "max_events_per_group": max(10, int(cfg.get("max_events_per_group", 50))),
        "enabled": bool(cfg.get("enabled", True)),
    }


def reset():
    global _last_run
    with _lock:
        _last_run = 0.0
        _group_cooldowns.clear()
        for key in _stats:
            _stats[key] = 0


def _category(event):
    text = f"{event.event_type} {event.description}".upper()
    if "BEHAVIOR" in text or "BASELINE" in text or "NEW_SERVER" in text:
        return "BEHAVIOR"
    if "DNS" in text:
        return "DNS"
    if any(x in text for x in ("TLS", "QUIC", "HTTP3")):
        return "TLS"
    if any(x in text for x in ("TCP", "SYN", "RST", "RETRANSMISSION", "ACK")):
        return "TCP"
    if any(x in text for x in ("PROCESS", "PID", "EXECUTABLE")):
        return "PROCESS"
    if any(x in text for x in ("ARP", "IPV6", "ICMP")):
        return "NETWORK"
    if any(x in text for x in ("HTTP", "SSH", "FTP", "SMTP", "DHCP", "SMB")):
        return "APPLICATION"
    return "OTHER"


def _severity(events):
    return max((getattr(e, "severity", "INFO") for e in events), key=lambda x: SEVERITY_RANK.get(x, 0))


def _group_key(event):
    src = getattr(event, "source_ip", None)
    dst = getattr(event, "destination_ip", None)
    if src or dst:
        return (src, dst)
    return ("__GLOBAL__", "__GLOBAL__")


def _recent_events(now):
    cfg = _cfg()
    with state.security_lock:
        return [
            event for event in state.security_events
            if now - getattr(event, "created_at", now) <= cfg["window_seconds"]
            and not str(getattr(event, "event_type", "")).startswith("CORRELATED_")
            and getattr(event, "event_type", "") != "Correlated network anomaly"
        ]


def _build_groups(events):
    cfg = _cfg()
    groups = defaultdict(list)
    for event in events:
        groups[_group_key(event)].append(event)

    # A source-only view catches related observations whose destination differs.
    by_source = defaultdict(list)
    for event in events:
        if getattr(event, "source_ip", None):
            by_source[(event.source_ip, "__ANY_DEST__")].append(event)

    merged = dict(groups)
    for key, values in by_source.items():
        if len(values) >= cfg["min_indicators"]:
            merged[key] = values
    return {key: values[:cfg["max_events_per_group"]] for key, values in merged.items()}


def _qualify(events):
    cfg = _cfg()
    unique_types = {getattr(e, "event_type", "") for e in events}
    categories = {_category(e) for e in events}
    categories.discard("OTHER")
    if len(unique_types) < cfg["min_indicators"]:
        return None
    if len(categories) < cfg["min_categories"]:
        return None
    return unique_types, categories


def _cooldown_key(key, types):
    return f"{key}|{'|'.join(sorted(types))}"


def correlate(force=False):
    global _last_run
    cfg = _cfg()
    if not cfg["enabled"]:
        return False

    now = time.time()
    with _lock:
        if not force and now - _last_run < 5:
            return False
        _last_run = now
        _stats["runs"] += 1

    events = _recent_events(now)
    groups = _build_groups(events)
    created = False
    used_event_sets = set()

    with _lock:
        _stats["groups_observed"] = len(groups)

    for key, group in groups.items():
        qualified = _qualify(group)
        if not qualified:
            continue
        unique_types, categories = qualified
        event_set = frozenset(id(item) for item in group)
        if event_set in used_event_sets:
            continue
        used_event_sets.add(event_set)
        cooldown_key = _cooldown_key(key, unique_types)

        with _lock:
            previous = _group_cooldowns.get(cooldown_key)
            if previous is not None and now - previous < cfg["cooldown_seconds"]:
                continue
            _group_cooldowns[cooldown_key] = now

        source_ip = None if key[0] == "__GLOBAL__" else key[0]
        destination_ip = None if key[1] in {"__GLOBAL__", "__ANY_DEST__"} else key[1]
        severity = _severity(group)
        if severity == "INFO":
            severity = "LOW"

        correlation_id = f"corr-{uuid.uuid4().hex[:12]}"
        evidence = [
            f"correlation_id={correlation_id}",
            f"indicators={len(unique_types)}",
            f"categories={','.join(sorted(categories))}",
            f"window_seconds={cfg['window_seconds']}",
            *[f"indicator={item}" for item in sorted(unique_types)[:8]],
            "Несколько независимых наблюдаемых индикаторов совпали во временном окне.",
            "Корреляция является приоритетом для расследования, а не доказательством атаки.",
        ]

        event = create_event(
            "Correlated network anomaly",
            severity,
            "Несколько наблюдаемых индикаторов связаны общим сетевым контекстом и требуют совместной проверки.",
            source_ip=source_ip,
            destination_ip=destination_ip,
            evidence=evidence,
        )
        event.correlation_id = correlation_id
        event.indicator_count = len(unique_types)
        event.indicator_types = sorted(unique_types)
        event.indicator_categories = sorted(categories)
        event.correlation_window_seconds = cfg["window_seconds"]

        add_event(event)
        created = True
        with _lock:
            _stats["correlations_created"] += 1
            _stats["indicators_correlated"] += len(unique_types)

    return created


def snapshot():
    with _lock:
        return dict(_stats)
