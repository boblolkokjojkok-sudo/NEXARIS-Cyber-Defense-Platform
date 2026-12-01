"""Defensive event-priority scoring for the SOC layer.

The score is a triage/priority indicator, not a claim that an attack occurred.
All inputs must come from observed analyzer events.
"""
from __future__ import annotations

import math
import threading
from dataclasses import dataclass


SEVERITY_BASE = {
    "INFO": 5,
    "LOW": 20,
    "MEDIUM": 40,
    "HIGH": 65,
    "CRITICAL": 90,
}

CATEGORY_BONUS = {
    "CORRELATED": 12,
    "BEHAVIORAL": 8,
    "RELIABILITY": 5,
    "DISCOVERY": 5,
    "APPLICATION": 3,
    "TLS": 3,
    "DNS": 3,
    "NETWORK": 2,
}

_lock = threading.Lock()
_stats = {"events_scored": 0, "high_priority": 0, "critical": 0}


def _category(event_type: str) -> str:
    text = (event_type or "").upper()
    if "CORRELAT" in text:
        return "CORRELATED"
    if text.startswith("NEW_SERVER_") or "ANOMALY" in text or "BASELINE" in text:
        return "BEHAVIORAL"
    if any(x in text for x in ("RETRANSMIT", "DUPLICATE_ACK", "FAST_RETRANSMIT", "TCP_")):
        return "RELIABILITY"
    if any(x in text for x in ("SCAN", "SWEEP", "DISCOVERY", "NEW_")):
        return "DISCOVERY"
    if any(x in text for x in ("DNS",)):
        return "DNS"
    if any(x in text for x in ("TLS", "QUIC", "HTTP3")):
        return "TLS"
    if any(x in text for x in ("HTTP", "SSH", "FTP", "SMTP", "DHCP", "SMB")):
        return "APPLICATION"
    return "NETWORK"


def score_event(event) -> tuple[int, list[str]]:
    """Return (0..100 priority score, human-readable factors)."""
    score = SEVERITY_BASE.get(str(event.severity).upper(), 10)
    factors = [f"severity={str(event.severity).upper()}"]

    category = _category(getattr(event, "event_type", ""))
    score += CATEGORY_BONUS.get(category, 0)
    factors.append(f"category={category}")

    occurrences = max(1, int(getattr(event, "occurrences", 1) or 1))
    occurrence_bonus = min(12, int(math.log2(occurrences)) * 2)
    if occurrence_bonus:
        score += occurrence_bonus
        factors.append(f"repeated={occurrences}")

    evidence_count = len(getattr(event, "evidence", []) or [])
    evidence_bonus = min(6, evidence_count)
    if evidence_bonus:
        score += evidence_bonus
        factors.append(f"evidence_items={evidence_count}")

    if getattr(event, "source_ip", None) and getattr(event, "destination_ip", None):
        score += 2
        factors.append("source_and_destination_observed")

    if category == "CORRELATED":
        score += 3
        factors.append("multiple_indicators_correlated")

    return max(0, min(100, score)), factors


def enrich(event):
    score, factors = score_event(event)
    event.risk_score = score
    event.risk_factors = factors
    event.risk_label = priority_label(score)
    with _lock:
        _stats["events_scored"] += 1
        if score >= 70:
            _stats["high_priority"] += 1
        if score >= 90:
            _stats["critical"] += 1
    return event


def priority_label(score: int) -> str:
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 20:
        return "LOW"
    return "INFO"


def snapshot():
    with _lock:
        return dict(_stats)


def reset():
    with _lock:
        for key in _stats:
            _stats[key] = 0
