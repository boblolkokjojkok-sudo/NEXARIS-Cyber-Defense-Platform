"""Recovery verification (RECOVER) for NEXARIS response actions.

Read-only. Given a recorded response action, this module checks whether observed
session data indicates the condition is resolved. It never claims a system is
fully recovered: it only reports whether new activity involving the target was
observed after execution, whether activity is still observed, or that there is
no data. Missing data is ``NO_DATA`` / ``UNKNOWN`` rather than a guess.
"""
from __future__ import annotations

from typing import Any

import flow_engine
import response.approvals as approvals

# Observed recovery states. These are observations, not guarantees.
NO_NEW_ACTIVITY = "NO_NEW_ACTIVITY_OBSERVED"
STILL_ACTIVE = "STILL_ACTIVE_OBSERVED"
NO_DATA = "NO_DATA"
UNKNOWN = "UNKNOWN"

_LIMITATIONS = [
    "Recovery is inferred from observed session traffic only.",
    "Absence of observed activity is not proof that a system is recovered.",
    "Out-of-band or encrypted activity invisible to the sensor is not assessed.",
]


def _target_flows(target: str) -> list[dict[str, Any]]:
    target = str(target)
    rows = []
    for flow in flow_engine.snapshot(limit=None):
        if target in {str(flow.get("src_ip")), str(flow.get("dst_ip"))}:
            rows.append(flow)
    return rows


def verify_action(action_id: str) -> dict[str, Any]:
    """Return an evidence-based recovery assessment for a recorded action."""
    action = approvals.get(action_id)
    if action is None:
        raise ValueError(f"action not found: {action_id}")

    target = action.get("target")
    executed_at = action.get("executed_at")
    result: dict[str, Any] = {
        "action_id": str(action_id),
        "action_type": action.get("action_type"),
        "target": target,
        "action_status": action.get("status"),
        "recovery_state": UNKNOWN,
        "reason": "",
        "observed": {
            "flows_total": 0,
            "flows_after_execution": 0,
            "last_seen": None,
            "executed_at": executed_at,
        },
        "limitations": list(_LIMITATIONS),
    }

    if executed_at is None:
        result["reason"] = "Action has not been executed; recovery cannot be verified."
        return result

    flows = _target_flows(target) if target else []
    result["observed"]["flows_total"] = len(flows)
    if not flows:
        result["recovery_state"] = NO_DATA
        result["reason"] = "No observed flows involve the target in the current session."
        return result

    executed = float(executed_at)
    after = [flow for flow in flows if float(flow.get("last_seen") or 0) > executed]
    result["observed"]["flows_after_execution"] = len(after)
    result["observed"]["last_seen"] = max(float(flow.get("last_seen") or 0) for flow in flows)
    if after:
        result["recovery_state"] = STILL_ACTIVE
        result["reason"] = "New activity involving the target was observed after execution."
    else:
        result["recovery_state"] = NO_NEW_ACTIVITY
        result["reason"] = "No new activity involving the target was observed after execution."
    return result
