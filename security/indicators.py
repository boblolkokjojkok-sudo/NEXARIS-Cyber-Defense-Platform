"""Passive metadata indicators used by Detection Engine 2.0."""
from __future__ import annotations

import ipaddress


def detect(flow: dict, *, new_flow: bool = False) -> list[dict]:
    findings = []
    protocol = str(flow.get("protocol", "")).upper()
    dst_port = int(flow.get("dst_port", 0) or 0)
    src_port = int(flow.get("src_port", 0) or 0)

    if protocol in {"TCP", "UDP"} and dst_port in {23, 2323}:
        findings.append({
            "kind": "NETWORK_INDICATOR",
            "severity": "LOW",
            "rule_id": "INDICATOR_LEGACY_REMOTE_SERVICE",
            "description": "Observed connection targets a legacy remote administration port",
            "evidence": [f"protocol={protocol}", f"destination_port={dst_port}"],
        })

    # Keep this informational: public/private classification is context, not risk.
    for field, value in (("src_ip", flow.get("src_ip")), ("dst_ip", flow.get("dst_ip"))):
        try:
            address = ipaddress.ip_address(str(value))
        except ValueError:
            continue
        if address.is_global:
            continue
        if address.is_private and field == "dst_ip" and new_flow:
            findings.append({
                "kind": "NETWORK_CONTEXT",
                "severity": "INFO",
                "rule_id": "CONTEXT_PRIVATE_DESTINATION",
                "description": "New flow targets a private address",
                "evidence": [f"destination={value}"],
            })
    return findings
