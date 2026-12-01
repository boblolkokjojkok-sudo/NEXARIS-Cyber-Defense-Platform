"""Alert lifecycle with defensive risk-priority metadata."""
from dataclasses import dataclass, asdict
import time
import uuid
import threading
import state


@dataclass
class Alert:
    alert_id: str
    created_at: float
    updated_at: float
    event_type: str
    severity: str
    status: str = "NEW"
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    description: str = ""
    occurrences: int = 1
    evidence: list | None = None
    related_event_id: str | None = None
    related_event_ids: list | None = None
    deduplication_key: str | None = None
    risk_score: int = 0
    risk_label: str = "INFO"
    risk_factors: list | None = None
    correlation_id: str | None = None
    indicator_count: int = 0
    indicator_types: list | None = None


_lock = threading.Lock()


def reset():
    with _lock:
        state.alerts.clear()


def ingest(event):
    deduplication_key = str(
        getattr(event, "deduplication_key", "") or
        f"{event.event_type}|{event.source_ip}|{event.destination_ip}|"
        f"{event.source_port}|{event.destination_port}"
    )
    event_id = str(getattr(event, "event_id", "") or "") or None
    now = time.time()
    with _lock:
        for alert in state.alerts.values():
            if alert.deduplication_key == deduplication_key and now - alert.updated_at < 300:
                alert.updated_at = now
                alert.occurrences += max(1, int(getattr(event, "occurrences", 1)))
                if event_id:
                    alert.related_event_ids = list(dict.fromkeys((alert.related_event_ids or []) + [event_id]))
                alert.risk_score = max(alert.risk_score, int(getattr(event, "risk_score", 0)))
                alert.risk_label = getattr(event, "risk_label", alert.risk_label)
                alert.risk_factors = list(dict.fromkeys((alert.risk_factors or []) + getattr(event, "risk_factors", [])))
                if getattr(event, "correlation_id", None):
                    alert.correlation_id = event.correlation_id
                    alert.indicator_count = max(alert.indicator_count, int(getattr(event, "indicator_count", 0)))
                    alert.indicator_types = list(dict.fromkeys((alert.indicator_types or []) + getattr(event, "indicator_types", [])))
                alert.evidence = list(dict.fromkeys((alert.evidence or []) + list(getattr(event, "evidence", []) or [])))
                return alert

        alert = Alert(
            alert_id=str(uuid.uuid4()),
            created_at=now,
            updated_at=now,
            event_type=event.event_type,
            severity=event.severity,
            status="NEW",
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            source_port=event.source_port,
            destination_port=event.destination_port,
            description=event.description,
            occurrences=max(1, int(getattr(event, "occurrences", 1))),
            evidence=list(getattr(event, "evidence", []) or []),
            related_event_id=event_id,
            related_event_ids=[event_id] if event_id else [],
            deduplication_key=deduplication_key,
            risk_score=int(getattr(event, "risk_score", 0)),
            risk_label=getattr(event, "risk_label", "INFO"),
            risk_factors=list(getattr(event, "risk_factors", [])),
            correlation_id=getattr(event, "correlation_id", None),
            indicator_count=int(getattr(event, "indicator_count", 0)),
            indicator_types=list(getattr(event, "indicator_types", [])),
        )
        state.alerts[alert.alert_id] = alert
        return alert


def set_status(alert_id, status):
    if status not in {"NEW", "ACKNOWLEDGED", "RESOLVED"}:
        return False
    with _lock:
        alert = state.alerts.get(alert_id)
        if not alert:
            return False
        alert.status = status
        alert.updated_at = time.time()
        try:
            import audit_log
            audit_log.record("alert_status_changed", details={"alert_id": alert_id, "status": status})
        except Exception:
            pass
        return True


def snapshot():
    with _lock:
        return [asdict(a) for a in sorted(state.alerts.values(), key=lambda x: x.updated_at, reverse=True)]
