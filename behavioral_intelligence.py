"""Behavioral baseline and anomaly evidence engine.

Metadata-only, defensive analysis. It maintains compact per-host, per-process and
per-server behavior profiles using minute buckets and compares new observations
with learned history. It never declares an attack; findings are observations
with measurable evidence.
"""
from collections import Counter, defaultdict, deque
import threading
import time

import config_manager
import security_events
import server_monitor

_lock = threading.RLock()
_profiles = {"host": {}, "process": {}, "server": {}}
_anomalies = deque(maxlen=2000)
_cooldowns = {}


def _cfg():
    cfg = config_manager.load_config().get("behavioral_baseline", {})
    return {
        "bucket_seconds": max(10, int(cfg.get("bucket_seconds", 60))),
        "warmup_buckets": max(2, int(cfg.get("warmup_buckets", 10))),
        "min_observations": max(1, int(cfg.get("min_observations", 3))),
        "rate_multiplier": max(1.5, float(cfg.get("rate_multiplier", 3.0))),
        "new_value_after_warmup": bool(cfg.get("detect_new_values", True)),
        "max_entities": max(100, int(cfg.get("max_entities", 5000))),
        "max_history_buckets": max(20, int(cfg.get("max_history_buckets", 1440))),
        "alert_cooldown": max(10, int(cfg.get("alert_cooldown_seconds", 300))),
    }


def reset():
    with _lock:
        _profiles = globals()["_profiles"]
        for group in _profiles.values():
            group.clear()
        _anomalies.clear()
        _cooldowns.clear()


def _entity_key(kind, value):
    if kind == "process":
        return str(value) if value is not None else None
    return str(value) if value else None


def _new_record(now):
    return {
        "first_seen": now,
        "last_seen": now,
        "observations": 0,
        "packets": 0,
        "bytes": 0,
        "flows": 0,
        "protocols": Counter(),
        "ports": Counter(),
        "peers": Counter(),
        "processes": Counter(),
        "dns": Counter(),
        "tls": Counter(),
        "buckets": deque(maxlen=_cfg()["max_history_buckets"]),
    }


def _get(kind, key, now):
    group = _profiles[kind]
    record = group.get(key)
    if record is None:
        cfg = _cfg()
        if len(group) >= cfg["max_entities"]:
            oldest = min(group, key=lambda k: group[k]["last_seen"])
            group.pop(oldest, None)
        record = _new_record(now)
        group[key] = record
    return record


def _bucket(record, now):
    bucket_size = _cfg()["bucket_seconds"]
    start = int(now // bucket_size) * bucket_size
    buckets = record["buckets"]
    if not buckets or buckets[-1]["start"] != start:
        buckets.append({"start": start, "packets": 0, "bytes": 0, "flows": 0})
    return buckets[-1]


def _mean(values):
    return sum(values) / len(values) if values else 0.0


def _rate_anomaly(record, bucket, metric, now):
    cfg = _cfg()
    history = [b[metric] for b in list(record["buckets"])[:-1] if b[metric] > 0]
    if len(history) < cfg["warmup_buckets"]:
        return None
    baseline = _mean(history[-cfg["warmup_buckets"]:])
    current = bucket[metric]
    if baseline <= 0 or current <= baseline * cfg["rate_multiplier"]:
        return None
    ratio = current / baseline
    return {
        "metric": metric,
        "current": current,
        "baseline": round(baseline, 3),
        "ratio": round(ratio, 2),
    }


def _categorical_anomaly(record, category, value):
    cfg = _cfg()
    if not cfg["new_value_after_warmup"] or not value:
        return False
    if record["observations"] < cfg["warmup_buckets"]:
        return False
    return value not in record[category]


def _emit(kind, severity, description, evidence, source_ip=None, destination_ip=None, destination_port=None, flow_id=None):
    now = time.time()
    signature = (kind, source_ip, destination_ip, destination_port, tuple(sorted(evidence)))
    cfg = _cfg()
    previous = _cooldowns.get(signature)
    if previous is not None and now - previous < cfg["alert_cooldown"]:
        return False
    _cooldowns[signature] = now
    if len(_cooldowns) > MAX_COOLDOWNS:
        oldest = next(iter(_cooldowns))
        _cooldowns.pop(oldest, None)
    event = security_events.create_event(
        kind,
        severity,
        description,
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=destination_port,
        evidence=evidence,
        flow_id=flow_id,
    )
    security_events.add_event(event)
    _anomalies.append({
        "timestamp": now,
        "event_type": kind,
        "severity": severity,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "evidence": list(evidence),
    })
    return True


def _update_record(record, flow, packet_size, now, is_new_flow):
    bucket = _bucket(record, now)
    size = int(packet_size)
    record["last_seen"] = now
    record["observations"] += 1
    record["packets"] += 1
    record["bytes"] += size
    bucket["packets"] += 1
    bucket["bytes"] += size
    if is_new_flow:
        record["flows"] += 1
        bucket["flows"] += 1
    protocol = str(flow.get("protocol", "UNKNOWN")).upper()
    record["protocols"][protocol] += 1
    for port in (flow.get("src_port"), flow.get("dst_port")):
        if port:
            record["ports"][int(port)] += 1
    for peer in (flow.get("src_ip"), flow.get("dst_ip")):
        if peer:
            record["peers"][str(peer)] += 1
    process_name = flow.get("process_name")
    if flow.get("process_status") == "MATCHED" and process_name:
        record["processes"][str(process_name)] += 1
    if flow.get("dns_domain"):
        record["dns"][str(flow["dns_domain"])] += 1
    if flow.get("tls_sni"):
        record["tls"][str(flow["tls_sni"])] += 1
    return bucket


def _inspect_entity(kind, key, flow, packet_size, now, is_new_flow):
    if key is None:
        return
    record = _get(kind, key, now)
    # Check novelty before recording the current observation; otherwise the
    # value would be inserted into the baseline before it could be classified
    # as new.
    observations = []
    for category, value in (
        ("protocols", flow.get("protocol")),
        ("ports", flow.get("dst_port")),
        ("peers", flow.get("dst_ip")),
        ("processes", flow.get("process_name") if flow.get("process_status") == "MATCHED" else None),
        ("dns", flow.get("dns_domain")),
        ("tls", flow.get("tls_sni")),
    ):
        if _categorical_anomaly(record, category, value):
            observations.append(("NEW_VALUE", {"category": category, "value": value}))

    bucket = _update_record(record, flow, packet_size, now, is_new_flow)

    for metric in ("packets", "bytes", "flows"):
        anomaly = _rate_anomaly(record, bucket, metric, now)
        if anomaly:
            observations.append(("RATE_ANOMALY", anomaly))

    source = flow.get("src_ip")
    destination = flow.get("dst_ip")
    severity = "LOW" if kind != "process" else "INFO"
    for anomaly_type, evidence in observations:
        if anomaly_type == "RATE_ANOMALY":
            metric = evidence["metric"]
            _emit(
                "BEHAVIOR_RATE_ANOMALY",
                severity,
                f"Observed {kind} behavior rate is above its learned baseline",
                [f"entity_type={kind}", f"entity={key}", f"metric={metric}", f"current={evidence['current']}", f"baseline={evidence['baseline']}", f"ratio={evidence['ratio']}x"],
                source,
                destination,
                flow.get("dst_port"),
                flow.get("flow_id"),
            )
        else:
            _emit(
                "BEHAVIOR_NEW_VALUE",
                severity,
                f"New {evidence['category']} observed for {kind} behavior profile",
                [f"entity_type={kind}", f"entity={key}", f"category={evidence['category']}", f"value={evidence['value']}"],
                source,
                destination,
                flow.get("dst_port"),
                flow.get("flow_id"),
            )


def inspect_packet(flow, packet_size, is_new_flow=False, server_ids=None, now=None):
    """Observe one packet for host/process/server behavior profiles."""
    if not flow:
        return
    now = time.time() if now is None else float(now)
    with _lock:
        server_ids = list(server_ids or server_monitor.match_profiles(flow))

        # Host profiles cover both endpoints; this makes remote server behavior
        # observable even when no explicit server profile exists.
        for host in (flow.get("src_ip"), flow.get("dst_ip")):
            _inspect_entity("host", _entity_key("host", host), flow, packet_size, now, is_new_flow)

        if flow.get("process_status") == "MATCHED" and flow.get("pid") is not None:
            _inspect_entity("process", _entity_key("process", flow.get("pid")), flow, packet_size, now, is_new_flow)

        for server_id in server_ids:
            _inspect_entity("server", _entity_key("server", server_id), flow, packet_size, now, is_new_flow)


def snapshot(kind=None, limit=100):
    with _lock:
        kinds = [kind] if kind else list(_profiles)
        result = {}
        for current in kinds:
            items = []
            for key, record in _profiles.get(current, {}).items():
                items.append({
                    "entity": key,
                    "first_seen": record["first_seen"],
                    "last_seen": record["last_seen"],
                    "observations": record["observations"],
                    "packets": record["packets"],
                    "bytes": record["bytes"],
                    "flows": record["flows"],
                    "protocols": record["protocols"].most_common(20),
                    "ports": record["ports"].most_common(20),
                    "peers": record["peers"].most_common(20),
                    "processes": record["processes"].most_common(20),
                    "dns": record["dns"].most_common(20),
                    "tls": record["tls"].most_common(20),
                    "baseline_buckets": len(record["buckets"]),
                })
            items.sort(key=lambda item: item["bytes"], reverse=True)
            result[current] = items[:int(limit)]
        return result[kinds[0]] if kind else result


def anomalies(limit=100):
    with _lock:
        return list(_anomalies)[-int(limit):]
