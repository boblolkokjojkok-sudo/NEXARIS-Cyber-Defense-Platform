"""Normalized defensive context passed into Detection Engine 2.0."""
from __future__ import annotations

from typing import Any


def build_flow_context(flow: dict[str, Any], *, new_flow: bool = False) -> dict[str, Any]:
    data = dict(flow or {})
    data["new_flow"] = bool(new_flow)
    src = str(data.get("src_ip") or "")
    dst = str(data.get("dst_ip") or "")
    data["external"] = bool(src and dst and src != dst)
    data["flow_age_seconds"] = max(0.0, float(data.get("duration", 0.0) or 0.0))
    data["packet_rate"] = (
        float(data.get("packets", 0) or 0) / data["flow_age_seconds"]
        if data["flow_age_seconds"] > 0 else 0.0
    )
    data["byte_rate"] = (
        float(data.get("bytes", 0) or 0) / data["flow_age_seconds"]
        if data["flow_age_seconds"] > 0 else 0.0
    )
    return data
