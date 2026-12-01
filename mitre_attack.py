"""MITRE ATT&CK mapping for NEXARIS detectors.

This module maps the platform's *existing* detector identifiers to a curated
subset of MITRE ATT&CK Enterprise technique identifiers. The mapping is an
analyst aid, not an attack verdict:

- A technique is attached only when the underlying observation has a defensible
  relationship to that technique. Volume-only, reliability-only or
  context-only observations are deliberately left unmapped.
- Every mapped technique carries an explicit rationale and a LOW/MEDIUM
  mapping confidence. ``HIGH`` is never produced, because the platform has no
  independent confirmation source.
- Unmapped detectors return ``mapped: False`` with ``UNKNOWN`` rather than a
  decorative technique.

The catalog is a curated subset, not a synchronized ATT&CK release. See
``catalog_version`` and ``limitations``.
"""
from __future__ import annotations

from typing import Any

CATALOG_VERSION = "curated-subset-v2-evidence-gated"
ATTACK_REFERENCE_BASE = "https://attack.mitre.org/techniques/"

MAPPING_CONFIDENCE = ("NONE", "LOW", "MEDIUM")
D3FEND_STATUS = "UNAVAILABLE"

# Curated technique subset. Names and tactics follow MITRE ATT&CK Enterprise.
TECHNIQUES: dict[str, dict[str, str]] = {
    "T1021": {
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "reference": f"{ATTACK_REFERENCE_BASE}T1021/",
    },
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "reference": f"{ATTACK_REFERENCE_BASE}T1046/",
    },
    "T1071.004": {
        "name": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "reference": f"{ATTACK_REFERENCE_BASE}T1071.004/",
    },
    "T1573": {
        "name": "Encrypted Channel",
        "tactic": "Command and Control",
        "reference": f"{ATTACK_REFERENCE_BASE}T1573/",
    },
}

# Detector id -> technique ids, mapping confidence and rationale. Only detectors
# that actually exist in this codebase are listed.
CANDIDATE_MAPPINGS: dict[str, dict[str, Any]] = {
    "INDICATOR_LEGACY_REMOTE_SERVICE": {
        "technique_ids": ["T1021"],
        "confidence": "MEDIUM",
        "rationale": "Connection targets a cleartext remote administration port (23/2323), which is the observable form of remote-service usage.",
    },
    "NEW_SERVER_DNS_DOMAIN": {
        "technique_ids": ["T1071.004"],
        "confidence": "LOW",
        "rationale": "A previously unseen DNS destination in server context can indicate an application-layer DNS channel; ordinary new domains produce the same observation.",
    },
    "NEW_SERVER_TLS_PROFILE": {
        "technique_ids": ["T1573"],
        "confidence": "LOW",
        "rationale": "A new TLS profile for a monitored server can indicate an encrypted channel; benign service change produces the same observation.",
    },
    "NEW_SERVER_PORT": {
        "technique_ids": ["T1046"],
        "confidence": "LOW",
        "rationale": "A newly observed port on a monitored server can reflect service discovery activity; legitimate service deployment produces the same observation.",
    },
    "RULE_NEW_EXTERNAL_PORT": {
        "technique_ids": ["T1046"],
        "confidence": "LOW",
        "rationale": "A newly observed outbound external destination/port can reflect discovery activity; normal first-contact traffic produces the same observation.",
    },
}

# Only mappings that are safe to publish as actual detector relationships.
# Candidate mappings remain candidates until a detector emits the corresponding
# stable rule identifier with its evidence gate satisfied.
RULE_MAPPINGS: dict[str, dict[str, Any]] = {
    "INDICATOR_LEGACY_REMOTE_SERVICE": CANDIDATE_MAPPINGS["INDICATOR_LEGACY_REMOTE_SERVICE"],
}

# Detectors deliberately left unmapped, with the reason recorded so the decision
# is auditable instead of silent.
UNMAPPED_RATIONALE: dict[str, str] = {
    "ANOMALY_TCP_RETRANSMISSION": "TCP reliability artifact; no ATT&CK technique is supported by this observation alone.",
    "ANOMALY_TCP_DUPACK": "TCP reliability artifact; no ATT&CK technique is supported by this observation alone.",
    "ANOMALY_FLOW_BURST": "Traffic volume alone is not attributable to a technique.",
    "CONTEXT_PRIVATE_DESTINATION": "Informational address-scope context, not adversarial behaviour.",
    "RULE_HIGH_RISK_EVENT": "Derived triage-priority rule; it inherits other detections and adds no independent technique.",
    "RULE_RELIABILITY_INDICATOR": "TCP reliability artifact; no ATT&CK technique is supported by this observation alone.",
    "RULE_DUP_ACK_INDICATOR": "TCP reliability artifact; no ATT&CK technique is supported by this observation alone.",
    "NEW_SERVER_CLIENT": "A new peer relationship alone is not attributable to a technique.",
    "NEW_SERVER_PROTOCOL": "A new protocol alone is not attributable to a technique.",
    "NEW_SERVER_DESTINATION": "A new destination alone is not attributable to a technique.",
    "NEW_SERVER_PROCESS": "A process appearing in server traffic is not itself an ATT&CK technique observation.",
}

LIMITATIONS = [
    "ATT&CK mapping is an analyst aid, not proof that a technique was executed.",
    "This is a curated subset, not a synchronized MITRE ATT&CK release.",
    "A mapping does not confirm malicious intent, an attacker or an intrusion.",
    "Unmapped detectors are reported as UNKNOWN, never as a decorative technique.",
    "No D3FEND technique is attached because this curated catalog has not verified a control-level mapping.",
]


def _defensive_countermeasures() -> dict[str, Any]:
    """Return an explicit empty D3FEND projection rather than inventing IDs."""
    return {
        "status": D3FEND_STATUS,
        "techniques": [],
        "limitations": [
            "D3FEND mapping is not verified for the selected detector/technique.",
            "No defensive control should be inferred from ATT&CK mapping alone.",
        ],
    }


def validate_catalog() -> list[str]:
    """Return catalog defects; a clean list is required before publishing mappings."""
    errors = []
    for rule_id, entry in {**CANDIDATE_MAPPINGS, **RULE_MAPPINGS}.items():
        if entry.get("confidence") not in {"LOW", "MEDIUM"}:
            errors.append(f"{rule_id}: invalid mapping confidence")
        if not entry.get("rationale"):
            errors.append(f"{rule_id}: missing rationale")
        if not entry.get("technique_ids") or any(t not in TECHNIQUES for t in entry["technique_ids"]):
            errors.append(f"{rule_id}: unknown or empty technique mapping")
    return errors


def _expand(technique_ids: list[str]) -> list[dict[str, str]]:
    rows = []
    for technique_id in technique_ids:
        meta = TECHNIQUES.get(technique_id) or {}
        rows.append({
            "technique_id": technique_id,
            "name": meta.get("name", "UNKNOWN"),
            "tactic": meta.get("tactic", "UNKNOWN"),
            "reference": meta.get("reference", ""),
        })
    return rows


def normalize_rule_id(rule_id: Any) -> str:
    return str(rule_id or "").strip().upper()


def lookup(rule_id: Any) -> dict[str, Any]:
    """Return the deterministic ATT&CK mapping decision for one detector id."""
    key = normalize_rule_id(rule_id)
    entry = RULE_MAPPINGS.get(key)
    if entry:
        return {
            "rule_id": key or "UNKNOWN",
            "mapped": True,
            "techniques": _expand(entry["technique_ids"]),
            "mapping_confidence": entry["confidence"],
            "rationale": entry["rationale"],
            "catalog_version": CATALOG_VERSION,
            "limitations": list(LIMITATIONS),
            "defensive_countermeasures": _defensive_countermeasures(),
        }
    rationale = UNMAPPED_RATIONALE.get(
        key,
        "No defensible ATT&CK relationship is defined for this detector.",
    )
    candidate = CANDIDATE_MAPPINGS.get(key)
    if candidate:
        rationale = "Metadata does not establish technique execution. " + candidate["rationale"]
    return {
        "rule_id": key or "UNKNOWN",
        "mapped": False,
        "mapping_status": "UNCONFIRMED" if candidate else "UNKNOWN",
        "candidate_techniques": _expand(candidate["technique_ids"]) if candidate else [],
        "techniques": [],
        "mapping_confidence": "NONE",
        "rationale": rationale,
        "catalog_version": CATALOG_VERSION,
        "limitations": list(LIMITATIONS),
        "defensive_countermeasures": _defensive_countermeasures(),
    }


def for_correlation(rule_ids: list[Any] | None) -> dict[str, Any]:
    """Return the union mapping for a correlated observation.

    A correlated event has no technique of its own; it only inherits the
    mapping of its contributing detectors. With no mapped contributor the result
    stays UNKNOWN.
    """
    rows = [lookup(rule_id) for rule_id in (rule_ids or [])]
    mapped = [row for row in rows if row["mapped"]]
    techniques: dict[str, dict[str, str]] = {}
    for row in mapped:
        for technique in row["techniques"]:
            techniques.setdefault(technique["technique_id"], technique)
    confidence = "NONE"
    if mapped:
        confidence = "LOW" if any(row["mapping_confidence"] == "LOW" for row in mapped) else "MEDIUM"
    return {
        "rule_id": "CORRELATED",
        "mapped": bool(techniques),
        "techniques": sorted(techniques.values(), key=lambda item: item["technique_id"]),
        "mapping_confidence": confidence,
        "rationale": "Correlated observation inherits the mapping of its contributing detectors." if techniques else "No contributing detector has a defensible ATT&CK mapping.",
        "contributing_rule_ids": sorted({row["rule_id"] for row in rows if row["rule_id"] != "UNKNOWN"}),
        "catalog_version": CATALOG_VERSION,
        "limitations": list(LIMITATIONS),
        "defensive_countermeasures": _defensive_countermeasures(),
    }


def catalog() -> list[dict[str, Any]]:
    """Return the curated technique catalog with the detectors mapped to it."""
    rows = []
    for technique_id, meta in sorted(TECHNIQUES.items()):
        detectors = sorted(
            rule_id for rule_id, entry in RULE_MAPPINGS.items()
            if technique_id in entry["technique_ids"]
        )
        rows.append({
            "technique_id": technique_id,
            "name": meta["name"],
            "tactic": meta["tactic"],
            "reference": meta["reference"],
            "mapped_detectors": detectors,
        })
    return rows


def summarize(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Count techniques across detection records that already carry ``mitre``."""
    by_technique: dict[str, int] = {}
    mapped = 0
    unmapped = 0
    rows = [row for row in (records or []) if isinstance(row, dict)]
    for row in rows:
        stored = row.get("mitre")
        rule_id = row.get("rule_id")
        if not rule_id and isinstance(stored, dict):
            rule_id = stored.get("rule_id")
        if normalize_rule_id(rule_id) == "CORRELATED":
            contributors = stored.get("contributing_rule_ids", []) if isinstance(stored, dict) else []
            info = for_correlation(contributors)
        else:
            # Re-evaluate at read time. Stored mappings are historical metadata,
            # not authority to publish a technique rejected by current policy.
            info = lookup(rule_id)
        if info.get("mapped"):
            mapped += 1
            for technique in info.get("techniques") or []:
                technique_id = str(technique.get("technique_id") or "UNKNOWN")
                by_technique[technique_id] = by_technique.get(technique_id, 0) + 1
        else:
            unmapped += 1
    return {
        "total": len(rows),
        "mapped": mapped,
        "unmapped": unmapped,
        "by_technique": dict(sorted(by_technique.items(), key=lambda item: (-item[1], item[0]))),
        "catalog_version": CATALOG_VERSION,
    }


def coverage() -> dict[str, Any]:
    """Report which known detectors are mapped and which are not."""
    detectors = sorted(set(RULE_MAPPINGS) | set(CANDIDATE_MAPPINGS) | set(UNMAPPED_RATIONALE))
    return {
        "catalog_version": CATALOG_VERSION,
        "techniques": len(TECHNIQUES),
        "detectors": len(detectors),
        "mapped_detectors": sorted(RULE_MAPPINGS),
        "unmapped_detectors": sorted((set(UNMAPPED_RATIONALE) | set(CANDIDATE_MAPPINGS)) - set(RULE_MAPPINGS)),
        "candidate_detectors": sorted(CANDIDATE_MAPPINGS),
        "limitations": list(LIMITATIONS),
    }
