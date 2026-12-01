# события сетевой безопасности

from dataclasses import dataclass, field, asdict
from hashlib import sha256
from uuid import uuid4
from datetime import datetime
import time

from core.contracts import EVENT_SCHEMA_VERSION, normalize_severity, severity_rank


@dataclass
class SecurityEvent:
    timestamp: str
    event_type: str
    severity: str
    event_id: str = field(default_factory=lambda: uuid4().hex)
    schema_version: int = EVENT_SCHEMA_VERSION
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    description: str = ""
    evidence: list[str] = field(default_factory=list)
    flow_id: str | None = None
    detection_id: str | None = None
    rule_id: str | None = None
    deduplication_key: str | None = None
    occurrences: int = 1
    first_seen: str | None = None
    last_seen: str | None = None
    created_at: float = field(default_factory=time.time, repr=False)
    risk_score: int = 0
    risk_label: str = "INFO"
    risk_factors: list[str] = field(default_factory=list)
    correlation_id: str | None = None
    indicator_count: int = 0
    indicator_types: list[str] = field(default_factory=list)
    indicator_categories: list[str] = field(default_factory=list)
    correlation_window_seconds: int | None = None

    def __post_init__(self):
        self.severity = normalize_severity(self.severity)
        try:
            self.schema_version = int(self.schema_version)
        except (TypeError, ValueError):
            self.schema_version = EVENT_SCHEMA_VERSION
        if self.first_seen is None:
            self.first_seen = self.timestamp
        if self.last_seen is None:
            self.last_seen = self.timestamp
        if self.deduplication_key is None:
            self.deduplication_key = event_deduplication_key(self)


def create_event(
    event_type,
    severity,
    description,
    source_ip=None,
    destination_ip=None,
    source_port=None,
    destination_port=None,
    evidence=None,
    flow_id=None,
    detection_id=None,
    rule_id=None,
    deduplication_key=None,
):
    now = datetime.now().strftime("%H:%M:%S")
    return SecurityEvent(
        timestamp=now,
        event_type=event_type,
        severity=severity,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        description=description,
        evidence=list(evidence or []),
        flow_id=str(flow_id) if flow_id not in (None, "") else None,
        detection_id=str(detection_id) if detection_id not in (None, "") else None,
        rule_id=str(rule_id) if rule_id not in (None, "") else None,
        deduplication_key=deduplication_key,
        first_seen=now,
        last_seen=now,
        created_at=time.time(),
    )


def _fingerprint(event):
    return (
        event.event_type,
        event.source_ip,
        event.destination_ip,
        event.source_port,
        event.destination_port,
    )


def event_deduplication_key(event):
    raw = "|".join(str(value or "") for value in _fingerprint(event))
    return "event:" + sha256(raw.encode("utf-8")).hexdigest()[:24]


def format_event(event):
    lines = [
        f"[{event.timestamp}] {event.severity}",
        event.event_type,
    ]

    if getattr(event, "occurrences", 1) > 1:
        lines.append(f"Occurrences: {event.occurrences}")
    if getattr(event, "risk_score", 0):
        lines.append(f"Risk priority: {event.risk_score}/100 ({getattr(event, 'risk_label', 'INFO')})")
        lines.append(f"First seen: {event.first_seen}")
        lines.append(f"Last seen:  {event.last_seen}")

    if event.source_ip is not None:
        lines.append(f"Source: {event.source_ip}")

    if event.destination_ip is not None:
        lines.append(f"Destination: {event.destination_ip}")

    if event.source_port is not None or event.destination_port is not None:
        lines.append(
            f"Ports: {event.source_port if event.source_port is not None else '-'} "
            f"-> {event.destination_port if event.destination_port is not None else '-'}"
        )

    if event.description:
        lines.append(f"Description: {event.description}")

    if getattr(event, "correlation_id", None):
        lines.append(f"Correlation: {event.correlation_id}")
        if getattr(event, "indicator_count", 0):
            lines.append(f"Indicators: {event.indicator_count}")

    if event.evidence:
        lines.append("Evidence:")
        lines.extend(f"  {item}" for item in event.evidence)

    return "\n".join(lines)


def event_to_dict(event):
    return asdict(event)


def add_event(event):
    # Единый defensive risk/priority scoring. Это triage score, не вердикт об атаке.
    import state
    try:
        import risk_engine
        if state.risk_engine_enabled:
            risk_engine.enrich(event)
    except Exception as error:
        with state.stats_lock:
            state.analysis_errors["risk_engine"] += 1
            state.analysis_last_errors["risk_engine"] = str(error)

    with state.security_lock:
        fingerprint = _fingerprint(event)
        now = time.time()

        for old_event in reversed(state.security_events):
            if _fingerprint(old_event) != fingerprint:
                continue

            age = now - getattr(old_event, "created_at", now)
            if age > 90:
                break

            old_severity = old_event.severity
            old_event.occurrences += 1
            old_event.last_seen = event.last_seen
            old_event.timestamp = event.timestamp
            old_event.created_at = event.created_at

            if event.description:
                old_event.description = event.description
            if not getattr(old_event, "flow_id", None) and getattr(event, "flow_id", None):
                old_event.flow_id = event.flow_id
            if not getattr(old_event, "detection_id", None) and getattr(event, "detection_id", None):
                old_event.detection_id = event.detection_id
            if not getattr(old_event, "rule_id", None) and getattr(event, "rule_id", None):
                old_event.rule_id = event.rule_id

            if getattr(event, "correlation_id", None):
                old_event.correlation_id = event.correlation_id
                old_event.indicator_count = max(old_event.indicator_count, event.indicator_count)
                old_event.indicator_types = list(dict.fromkeys(old_event.indicator_types + event.indicator_types))
                old_event.indicator_categories = list(dict.fromkeys(old_event.indicator_categories + event.indicator_categories))
                old_event.correlation_window_seconds = event.correlation_window_seconds

            for item in event.evidence:
                if item not in old_event.evidence:
                    old_event.evidence.append(item)

            # обновлённое событие становится самым свежим
            try:
                state.security_events.remove(old_event)
            except ValueError:
                pass
            state.security_events.append(old_event)

            if severity_rank(event.severity) > severity_rank(old_event.severity):
                old_event.severity = event.severity
                state.security_event_counts[old_severity] = max(
                    0, state.security_event_counts.get(old_severity, 0) - 1
                )
                state.security_event_counts[event.severity] += 1

            return False

        state.security_events.append(event)
        state.security_event_counts[event.severity] += 1

    try:
        import alert_manager, incident_manager
        alert = alert_manager.ingest(event)
        incident_manager.ingest_alert(alert)
    except Exception:
        pass

    try:
        import integration
        integration.send_event(event_to_dict(event))
    except Exception:
        pass

    try:
        import central_forwarder
        central_forwarder.publish_event(event_to_dict(event), sensor_id="local")
    except Exception:
        pass

    try:
        import audit_log
        audit_log.record("security_event", details={"event_type": event.event_type, "severity": event.severity, "risk_score": event.risk_score})
    except Exception:
        pass

    print(f"\n[SECURITY] {event.severity} | {event.event_type}")

    if event.source_ip is not None:
        print(f"  Source: {event.source_ip}")

    if event.destination_ip is not None:
        print(f"  Destination: {event.destination_ip}")

    if event.description:
        print(f"  {event.description}")

    if getattr(event, "correlation_id", None):
        print(f"  Correlation: {event.correlation_id}")
        if getattr(event, "indicator_count", 0):
            print(f"  Indicators: {event.indicator_count}")

    if event.evidence:
        for item in event.evidence:
            print(f"  - {item}")

    return True
