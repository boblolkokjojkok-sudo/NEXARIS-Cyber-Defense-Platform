"""Static presentation metadata for the NEXARIS operational UI.

This module contains labels and icons only. It must never contain packets,
events, endpoints, verdicts, counters, or other telemetry-looking examples.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MetricSpec:
    key: str
    title: str
    subtitle: str
    value: str = "—"
    delta: str = "WAITING"
    icon: str = "◈"


def metric_specs() -> tuple[MetricSpec, ...]:
    return (
        MetricSpec("packets", "Packets", "capture total", icon="◉"),
        MetricSpec("traffic", "Traffic", "capture total", icon="↯"),
        MetricSpec("flows", "Active Flows", "last 60 sec", icon="⌁"),
        MetricSpec("hosts", "Hosts", "active endpoints", icon="⌂"),
        MetricSpec("events", "Security Events", "engine signals", icon="✦"),
        MetricSpec("alerts", "Alerts", "new / total", icon="⚠"),
        MetricSpec("incidents", "Incidents", "open / total", icon="◆"),
    )