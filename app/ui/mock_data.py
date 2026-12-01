"""Centralized UI demo/mock data for NEXARIS.

Live telemetry can replace these values through DashboardView.update_telemetry().
Keeping the visual defaults here makes redesigns safe and localized.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class MetricSpec:
    key: str
    title: str
    subtitle: str
    value: str = "—"
    delta: str = "—"
    icon: str = "◈"


@dataclass
class MockData:
    metrics: list[MetricSpec] = field(default_factory=lambda: [
        MetricSpec("packets", "Packets", "capture total", "—", "WAITING", "◉"),
        MetricSpec("traffic", "Traffic", "capture total", "—", "WAITING", "↯"),
        MetricSpec("flows", "Active Flows", "last 60 sec", "—", "WAITING", "⌁"),
        MetricSpec("hosts", "Hosts", "active endpoints", "—", "WAITING", "⌂"),
        MetricSpec("events", "Security Events", "engine signals", "—", "WAITING", "✦"),
        MetricSpec("alerts", "Alerts", "new / total", "—", "WAITING", "⚠"),
        MetricSpec("incidents", "Incidents", "open / total", "—", "WAITING", "◆"),
    ])
    risk: str = "MEDIUM"
    assistant_lines: list[str] = field(default_factory=lambda: [
        "> Анализирую трафик...",
        "> Системы работают штатно.",
        "> Угрозы не обнаружены.",
    ])
    connections: list[dict] = field(default_factory=lambda: [
        {"source": "192.0.2.10", "destination": "198.51.100.10:443", "protocol": "TCP", "packets": 327},
        {"source": "192.0.2.10", "destination": "198.51.100.20:443", "protocol": "TCP", "packets": 184},
        {"source": "192.0.2.10", "destination": "203.0.113.30:8010", "protocol": "TCP", "packets": 142},
        {"source": "192.0.2.20", "destination": "192.0.2.10:5532", "protocol": "TCP", "packets": 67},
    ])
    events: list[dict] = field(default_factory=lambda: [
        {"time": "14:27", "severity": "HIGH", "title": "Suspicious Connection", "detail": "198.51.100.10:443"},
        {"time": "14:26", "severity": "MEDIUM", "title": "New TLS SNI", "detail": "observed on active flow"},
        {"time": "14:25", "severity": "LOW", "title": "New Host Detected", "detail": "192.0.2.20"},
        {"time": "14:24", "severity": "INFO", "title": "Baseline Update", "detail": "behavior model refreshed"},
    ])
