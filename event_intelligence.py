"""Read-only event intelligence for SOC investigation."""
from collections import Counter
from datetime import datetime, timezone
import state
import alert_manager
import incident_manager


def snapshot(limit=200):
    with state.security_lock:
        events = list(state.security_events)
    alerts = alert_manager.snapshot()
    incidents = incident_manager.snapshot()
    by_type = Counter(getattr(e, "event_type", "UNKNOWN") for e in events)
    by_severity = Counter(getattr(e, "severity", "INFO") for e in events)
    correlations = Counter(getattr(e, "correlation_id", None) for e in events if getattr(e, "correlation_id", None))
    return {
        "events": [e.__dict__.copy() if hasattr(e, "__dict__") else e for e in events[-int(limit):][::-1]],
        "alerts": alerts[:int(limit)],
        "incidents": incidents[:int(limit)],
        "event_count": len(events),
        "alert_count": len(alerts),
        "incident_count": len(incidents),
        "by_type": dict(by_type),
        "by_severity": dict(by_severity),
        "correlations": [{"correlation_id": k, "count": v} for k, v in correlations.most_common(50)],
    }


def _timeline_timestamp(value):
    """Normalize event timestamps for stable chronological sorting.

    Supported values include Unix timestamps, HH:MM:SS clock strings,
    and ISO-8601 datetime strings. Invalid/missing values sort last.
    """
    if value is None or value == "":
        return 0.0

    if isinstance(value, (int, float)):
        return float(value)

    text = str(value).strip()
    if not text:
        return 0.0

    try:
        return float(text)
    except (TypeError, ValueError):
        pass

    # Common display-only event format produced by the analyzer.
    try:
        clock = datetime.strptime(text, "%H:%M:%S")
        now = datetime.now()
        return datetime.combine(now.date(), clock.time()).timestamp()
    except ValueError:
        pass

    # ISO-8601, including a trailing Z.
    try:
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            return parsed.timestamp()
        return parsed.astimezone(timezone.utc).timestamp()
    except (TypeError, ValueError, OverflowError):
        return 0.0


def timeline(limit=200):
    rows = []
    with state.security_lock:
        for e in state.security_events:
            d = e.__dict__.copy() if hasattr(e, "__dict__") else dict(e)
            rows.append({"kind": "event", **d})
    for a in alert_manager.snapshot():
        rows.append({"kind": "alert", "timestamp": a.get("updated_at", a.get("created_at")), **a})
    rows.sort(
        key=lambda x: _timeline_timestamp(x.get("timestamp", x.get("created_at"))),
        reverse=True,
    )
    return rows[:max(1, int(limit))]
