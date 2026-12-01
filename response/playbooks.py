"""Controlled response playbook catalog for NEXARIS.

Playbooks map observed detection/investigation kinds to investigation steps and
proposed response actions. Every proposed action carries a risk level and an
explicit approval requirement. The platform never enforces an action
automatically: ``automated`` is always ``False`` and ``enforcement`` is always
``MANUAL``. The catalog is read-only data.
"""
from __future__ import annotations

from typing import Any

import detection_playbooks

# Response action types. ``requires_approval`` drives the maker-checker workflow
# in :mod:`response.approvals`. Nothing here executes on the network.
ACTION_TYPES: dict[str, dict[str, Any]] = {
    "MONITOR": {
        "title": "Continue monitoring",
        "risk_level": "LOW",
        "requires_approval": False,
    },
    "COLLECT_EVIDENCE": {
        "title": "Collect and attach evidence",
        "risk_level": "LOW",
        "requires_approval": False,
    },
    "NOTIFY_OWNER": {
        "title": "Notify asset owner / analyst",
        "risk_level": "LOW",
        "requires_approval": False,
    },
    "ESCALATE": {
        "title": "Escalate to incident response",
        "risk_level": "MEDIUM",
        "requires_approval": False,
    },
    "RESTRICT_SESSION": {
        "title": "Restrict an observed session (planned, manual)",
        "risk_level": "HIGH",
        "requires_approval": True,
    },
    "BLOCK_INDICATOR": {
        "title": "Block an observed indicator (planned, manual)",
        "risk_level": "HIGH",
        "requires_approval": True,
    },
    "ISOLATE_HOST": {
        "title": "Isolate a host (planned, manual)",
        "risk_level": "CRITICAL",
        "requires_approval": True,
    },
}


def _action(action_type: str) -> dict[str, Any]:
    meta = ACTION_TYPES[action_type]
    return {
        "action_type": action_type,
        "title": meta["title"],
        "risk_level": meta["risk_level"],
        "requires_approval": bool(meta["requires_approval"]),
        "automated": False,
        "enforcement": "MANUAL",
    }


# Playbook id -> proposed response actions. Investigation steps are reused from
# the existing detection_playbooks module so recommendations stay consistent.
_PLAYBOOK_ACTIONS: dict[str, list[str]] = {
    "NEW_EXTERNAL_FLOW": ["MONITOR", "COLLECT_EVIDENCE"],
    "TCP_RELIABILITY": ["MONITOR"],
    "TLS_PROFILE_CHANGE": ["MONITOR", "COLLECT_EVIDENCE"],
    "SERVER_DRIFT": ["MONITOR", "COLLECT_EVIDENCE", "ESCALATE"],
    "CORRELATED_INDICATORS": ["ESCALATE", "COLLECT_EVIDENCE", "RESTRICT_SESSION"],
}

_DEFAULT_ACTIONS = ["MONITOR", "COLLECT_EVIDENCE"]


def catalog() -> list[dict[str, Any]]:
    """Return the controlled playbook catalog sorted by playbook id."""
    result: list[dict[str, Any]] = []
    for playbook_id in sorted(detection_playbooks.all_playbooks()):
        steps = detection_playbooks.all_playbooks()[playbook_id]
        actions = [_action(name) for name in _PLAYBOOK_ACTIONS.get(playbook_id, _DEFAULT_ACTIONS)]
        result.append({
            "playbook_id": playbook_id,
            "title": playbook_id.replace("_", " ").title(),
            "investigation_steps": list(steps),
            "response_actions": actions,
            "requires_approval": any(item["requires_approval"] for item in actions),
            "max_risk_level": _max_risk(actions),
        })
    return result


def _max_risk(actions: list[dict[str, Any]]) -> str:
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    if not actions:
        return "LOW"
    return max(actions, key=lambda item: order.get(item["risk_level"], 0))["risk_level"]


def get(playbook_id: str) -> dict[str, Any] | None:
    for item in catalog():
        if item["playbook_id"] == playbook_id:
            return item
    return None


def recommend(playbook_id: str) -> dict[str, Any]:
    """Return a playbook recommendation, or an explicit UNKNOWN placeholder."""
    item = get(playbook_id)
    if item is None:
        return {
            "playbook_id": playbook_id,
            "known": False,
            "investigation_steps": list(detection_playbooks.recommend(playbook_id)["steps"]),
            "response_actions": [_action(name) for name in _DEFAULT_ACTIONS],
            "requires_approval": False,
            "max_risk_level": "LOW",
        }
    return {"known": True, **item}


def action_types() -> list[dict[str, Any]]:
    return [_action(name) for name in sorted(ACTION_TYPES)]
