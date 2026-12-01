"""Incident grouping for defensive investigation workflows."""
from dataclasses import dataclass, asdict
import time
import uuid
import threading
import state


@dataclass
class Incident:
    incident_id: str
    created_at: float
    updated_at: float
    title: str
    severity: str
    status: str = "OPEN"
    alert_ids: list | None = None
    event_types: list | None = None
    notes: list | None = None
    risk_score: int = 0
    risk_label: str = "INFO"
    correlation_ids: list | None = None


_lock = threading.Lock()


def reset():
    with _lock:
        state.incidents.clear()


def _rank(value):
    return {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}.get(value, 0)


def ingest_alert(alert):
    now = time.time()
    with _lock:
        for inc in state.incidents.values():
            if inc.status == "CLOSED" or now - inc.updated_at > 900:
                continue
            if alert.alert_id in (inc.alert_ids or []):
                return inc

            same_correlation = bool(
                getattr(alert, "correlation_id", None)
                and getattr(alert, "correlation_id", None) in (inc.correlation_ids or [])
            )
            same_source = bool(
                alert.source_ip
                and any(
                    state.alerts.get(aid)
                    and state.alerts[aid].source_ip == alert.source_ip
                    for aid in (inc.alert_ids or [])
                )
            )
            if same_correlation or same_source:
                inc.alert_ids = (inc.alert_ids or []) + [alert.alert_id]
                inc.event_types = list(dict.fromkeys((inc.event_types or []) + [alert.event_type]))
                if getattr(alert, "correlation_id", None):
                    inc.correlation_ids = list(dict.fromkeys((inc.correlation_ids or []) + [alert.correlation_id]))
                inc.risk_score = max(inc.risk_score, int(getattr(alert, "risk_score", 0)))
                if _rank(getattr(alert, "risk_label", "INFO")) > _rank(inc.risk_label):
                    inc.risk_label = getattr(alert, "risk_label", inc.risk_label)
                if _rank(alert.severity) > _rank(inc.severity):
                    inc.severity = alert.severity
                inc.updated_at = now
                return inc

        inc = Incident(
            str(uuid.uuid4()), now, now,
            f"Network investigation: {alert.event_type}",
            alert.severity, "OPEN",
            [alert.alert_id], [alert.event_type], [],
            int(getattr(alert, "risk_score", 0)),
            getattr(alert, "risk_label", "INFO"),
            [getattr(alert, "correlation_id", None)] if getattr(alert, "correlation_id", None) else [],
        )
        state.incidents[inc.incident_id] = inc
        return inc


def set_status(incident_id, status):
    if status not in {"OPEN", "ACKNOWLEDGED", "RESOLVED", "CLOSED"}:
        return False
    with _lock:
        incident = state.incidents.get(incident_id)
        if not incident:
            return False
        incident.status = status
        incident.updated_at = time.time()
        try:
            import audit_log
            audit_log.record("incident_status_changed", details={"incident_id": incident_id, "status": status})
        except Exception:
            pass
        return True


def add_note(incident_id, note):
    note = str(note).strip()
    if not note:
        return False
    with _lock:
        incident = state.incidents.get(incident_id)
        if not incident:
            return False
        incident.notes = (incident.notes or []) + [{
            "timestamp": time.time(),
            "text": note,
        }]
        incident.updated_at = time.time()
        try:
            import audit_log
            audit_log.record("incident_note_added", details={"incident_id": incident_id})
        except Exception:
            pass
        return True


def close(incident_id):
    return set_status(incident_id, "CLOSED")


def snapshot():
    with _lock:
        return [asdict(x) for x in sorted(state.incidents.values(), key=lambda x: x.updated_at, reverse=True)]
