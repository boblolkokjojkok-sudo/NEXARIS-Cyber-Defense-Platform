"""Shared NEXARIS evidence-classification and confidence contract.

Every conclusion the platform publishes must be evidence-based and classified.
This module centralizes the taxonomy from the NEXARIS master prompt so that
detections, investigations and reports speak the same language instead of
scattering string literals.

Evidence classes:
- ``OBSERVED``   — directly observed
- ``CORRELATED`` — related to other observations
- ``INFERRED``   — logically derived
- ``CONFIRMED``  — independently confirmed
- ``UNKNOWN``    — insufficient evidence

Confidence levels describe confidence in the observation itself, never in an
attribution or malicious intent. ``CONFIRMED``/``HIGH`` are only produced when
there is independent confirmation; the platform never fabricates them.
"""
from __future__ import annotations

from typing import Any

EVIDENCE_CLASSES = ("OBSERVED", "CORRELATED", "INFERRED", "CONFIRMED", "UNKNOWN")
CONFIDENCE_LEVELS = ("NONE", "LOW", "MEDIUM", "HIGH")

# Deterministic class -> default confidence, used only when no stronger signal
# exists. It never upgrades an observation to CONFIRMED/HIGH.
_CLASS_DEFAULT_CONFIDENCE = {
    "OBSERVED": "MEDIUM",
    "CORRELATED": "MEDIUM",
    "INFERRED": "LOW",
    "CONFIRMED": "HIGH",
    "UNKNOWN": "NONE",
}


def normalize_evidence_class(value: Any, default: str = "UNKNOWN") -> str:
    text = str(value or default).upper().strip()
    return text if text in EVIDENCE_CLASSES else default


def normalize_confidence(value: Any, default: str = "NONE") -> str:
    text = str(value or default).upper().strip()
    return text if text in CONFIDENCE_LEVELS else default


def evidence_record(
    evidence_class: Any,
    confidence: Any = None,
    *,
    basis: list[str] | None = None,
    limitations: list[str] | None = None,
) -> dict[str, Any]:
    """Return a normalized evidence record.

    ``confidence`` defaults to the class default when omitted, so callers never
    have to invent a number.
    """
    normalized_class = normalize_evidence_class(evidence_class)
    if confidence is None:
        confidence = _CLASS_DEFAULT_CONFIDENCE.get(normalized_class, "NONE")
    return {
        "evidence_class": normalized_class,
        "confidence": normalize_confidence(confidence),
        "basis": [str(item) for item in (basis or [])],
        "limitations": [str(item) for item in (limitations or [])],
    }


def classify_detection(category: Any, matched_conditions: Any = None) -> dict[str, Any]:
    """Classify a detection finding deterministically.

    Direct detectors (rule/anomaly/indicator/context) produce ``OBSERVED``
    evidence. A correlation finding is ``CORRELATED``. No detector produces
    ``CONFIRMED`` or ``INFERRED`` on its own.
    """
    name = str(category or "").lower()
    conditions = list(matched_conditions or [])
    if name == "correlation":
        return evidence_record("CORRELATED", basis=["correlated observations"])
    if name in {"rule", "anomaly", "indicator", "context"}:
        # Matched conditions prove an observation, not its malicious intent or
        # independent confirmation. A second source is required for HIGH.
        limitations = [] if conditions else ["Matched conditions were not recorded."]
        return evidence_record("OBSERVED", "MEDIUM", basis=[f"{name} detector"],
                               limitations=limitations)
    return evidence_record("UNKNOWN", basis=["unclassified detector"])


def summarize(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Count evidence classes and confidence levels across records."""
    by_class = {name: 0 for name in EVIDENCE_CLASSES}
    by_confidence = {name: 0 for name in CONFIDENCE_LEVELS}
    rows = [row for row in (records or []) if isinstance(row, dict)]
    for row in rows:
        by_class[normalize_evidence_class(row.get("evidence_class"))] += 1
        by_confidence[normalize_confidence(row.get("confidence"))] += 1
    return {"total": len(rows), "by_class": by_class, "by_confidence": by_confidence}


def _report_data_state(report: dict[str, Any]) -> str:
    for key in ("data_state", "evidence_state"):
        if report.get(key):
            return str(report[key]).upper()
    posture = report.get("posture")
    if isinstance(posture, dict) and posture.get("data_state"):
        return str(posture["data_state"]).upper()
    summary = report.get("summary")
    if isinstance(summary, dict) and "total" in summary:
        return "OBSERVED" if int(summary.get("total") or 0) else "NO_DATA"
    return "UNKNOWN"


def for_report(report: dict[str, Any]) -> dict[str, Any]:
    """Derive an evidence section for a read-only report.

    Reports summarize directly observed local data, so they are ``OBSERVED`` at
    most. Completeness lowers confidence; missing data yields ``UNKNOWN``. The
    platform never claims ``CONFIRMED`` without independent confirmation.
    """
    report = report if isinstance(report, dict) else {}
    state = _report_data_state(report)
    completeness = str(report.get("completeness") or "").upper()
    if state in {"NO_DATA", "UNAVAILABLE"}:
        return evidence_record(
            "UNKNOWN",
            "NONE",
            basis=[f"data_state={state}"],
            limitations=["No observed data supports a conclusion."],
        )
    if state not in {"OBSERVED", "PARTIAL", "AVAILABLE"}:
        return evidence_record(
            "UNKNOWN", "NONE", basis=["data_state=UNKNOWN"],
            limitations=["Report does not expose an explicit observed data state."],
        )
    confidence = "NONE"
    limitations = ["Conclusions reflect local observed data only and are not independently confirmed."]
    if completeness == "PARTIAL":
        limitations.append("Some sources were unavailable; completeness is not a confidence assessment.")
    limitations.append("Report confidence was not independently assessed; completeness does not establish confidence.")
    return evidence_record("OBSERVED", confidence, basis=[f"data_state={state}"], limitations=limitations)
