"""Observed-context blast radius assessment for planned response actions.

The assessment describes what the platform has actually observed about a target
(active flows, peers, ports, configured server profile). It is advisory only and
explicitly does NOT claim to know the full environment impact: dependencies,
business criticality and offline services may be unknown to a passive sensor.
Missing data is reported as ``NO_DATA`` / ``UNKNOWN`` rather than guessed.
"""
from __future__ import annotations

from typing import Any

import flow_engine
import host_intelligence
import server_monitor

ACTIVE_WINDOW_SECONDS = 300.0


def _flows_for(target: str) -> list[dict[str, Any]]:
    target = str(target)
    rows = []
    for flow in flow_engine.snapshot(limit=None):
        if target in {str(flow.get("src_ip")), str(flow.get("dst_ip"))}:
            rows.append(flow)
    return rows


def assess(target: str | None = None, *, server_id: str | None = None) -> dict[str, Any]:
    """Return an observed-context blast radius assessment for a target."""
    if not target and not server_id:
        raise ValueError("target or server_id is required")

    ips: set[str] = set()
    profile = None
    if server_id:
        profile = server_monitor.get_profile(server_id)
        if profile is not None:
            ips.update(str(ip) for ip in profile.ips)
    if target:
        ips.add(str(target))

    if not ips:
        return _empty("UNKNOWN", "No target address could be resolved from the configured profile.")

    flows: list[dict[str, Any]] = []
    for ip in sorted(ips):
        flows.extend(_flows_for(ip))

    # De-duplicate flows by flow_id/flow_key when available.
    unique: dict[str, dict[str, Any]] = {}
    for flow in flows:
        key = str(flow.get("flow_id") or flow.get("flow_key") or id(flow))
        unique[key] = flow
    flows = list(unique.values())

    if not flows:
        return _empty("NO_DATA", "No observed flows involve the target in the current session.")

    peers: set[str] = set()
    ports: set[str] = set()
    protocols: set[str] = set()
    active = 0
    now = _now()
    for flow in flows:
        for ip in (flow.get("src_ip"), flow.get("dst_ip")):
            if ip and str(ip) not in ips:
                peers.add(str(ip))
        for port in (flow.get("src_port"), flow.get("dst_port")):
            if port is not None:
                ports.add(str(int(port)))
        if flow.get("protocol"):
            protocols.add(str(flow.get("protocol")).upper())
        if now - float(flow.get("last_seen", 0) or 0) <= ACTIVE_WINDOW_SECONDS:
            active += 1

    host_record = None
    for ip in sorted(ips):
        record = host_intelligence.get(ip)
        if record:
            host_record = record
            break

    dependencies = []
    if profile is not None:
        dependencies.append({
            "kind": "configured_server_profile",
            "server_id": profile.server_id,
            "name": profile.name,
            "direction": profile.direction,
            "fqdn": list(profile.fqdn),
        })

    return {
        "target": sorted(ips)[0] if len(ips) == 1 else None,
        "targets": sorted(ips),
        "data_state": "OBSERVED",
        "observed": {
            "flows": len(flows),
            "active_flows": active,
            "peers": sorted(peers)[:50],
            "ports": sorted(ports, key=lambda value: int(value))[:50],
            "protocols": sorted(protocols),
            "host_bytes": int(host_record.get("bytes", 0)) if host_record else 0,
        },
        "business_criticality": profile.name if profile is not None else "UNKNOWN",
        "dependencies": dependencies,
        "services": sorted(ports, key=lambda value: int(value))[:50],
        "assessment": {
            "isolation_impact": "UNKNOWN",
            "note": "Impact depends on environment knowledge the passive sensor may not have.",
        },
        "limitations": [
            "Assessment reflects observed session traffic only.",
            "Business criticality is UNKNOWN unless a server profile is configured.",
            "Offline services and external dependencies are not observable.",
        ],
    }


def _empty(data_state: str, message: str) -> dict[str, Any]:
    return {
        "target": None,
        "targets": [],
        "data_state": data_state,
        "observed": {"flows": 0, "active_flows": 0, "peers": [], "ports": [], "protocols": [], "host_bytes": 0},
        "business_criticality": "UNKNOWN",
        "dependencies": [],
        "services": [],
        "assessment": {"isolation_impact": "UNKNOWN", "note": message},
        "limitations": [
            "Assessment reflects observed session traffic only.",
            "Business criticality is UNKNOWN unless a server profile is configured.",
            "Offline services and external dependencies are not observable.",
        ],
    }


def _now() -> float:
    import time
    return time.time()
