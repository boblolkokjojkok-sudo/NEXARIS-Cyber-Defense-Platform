"""Bounded metadata-only anomaly detectors for observed network flows."""
from __future__ import annotations


def detect(flow: dict, *, new_flow: bool = False) -> list[dict]:
    """Return observations, not attack verdicts."""
    findings = []
    protocol = str(flow.get("protocol", "")).upper()
    packets = int(flow.get("packets", 0) or 0)
    duration = max(0.0, float(flow.get("duration", 0.0) or 0.0))
    retrans = int(flow.get("retransmissions", 0) or 0)
    dupacks = int(flow.get("duplicate_acks", 0) or 0)
    byte_rate = float(flow.get("byte_rate", 0.0) or 0.0)
    packet_rate = float(flow.get("packet_rate", 0.0) or 0.0)

    if protocol == "TCP" and retrans >= 3:
        findings.append({
            "kind": "NETWORK_ANOMALY",
            "severity": "LOW",
            "rule_id": "ANOMALY_TCP_RETRANSMISSION",
            "description": "TCP flow shows repeated retransmission indicators",
            "evidence": [f"retransmissions={retrans}", f"packets={packets}"],
        })

    if protocol == "TCP" and dupacks >= 3:
        findings.append({
            "kind": "NETWORK_ANOMALY",
            "severity": "LOW",
            "rule_id": "ANOMALY_TCP_DUPACK",
            "description": "TCP flow shows repeated duplicate ACK indicators",
            "evidence": [f"duplicate_acks={dupacks}", f"packets={packets}"],
        })

    # Conservative burst threshold: only report sustained metadata-level bursts.
    if packets >= 25 and duration <= 15 and packet_rate >= 8.0:
        findings.append({
            "kind": "NETWORK_ANOMALY",
            "severity": "LOW",
            "rule_id": "ANOMALY_FLOW_BURST",
            "description": "Observed flow has a sustained high packet rate",
            "evidence": [
                f"packets={packets}",
                f"duration={duration:.2f}s",
                f"packet_rate={packet_rate:.2f}/s",
                f"byte_rate={byte_rate:.2f}/s",
            ],
        })

    return findings
