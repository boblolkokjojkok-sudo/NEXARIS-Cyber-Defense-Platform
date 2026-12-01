"""Optional metadata-only forwarding from a sensor to an authorized central SOC."""
import json
import os
from urllib.request import Request, urlopen

import config_manager


def _settings():
    cfg = config_manager.load_config().get("central_soc", {})
    return cfg


def _post(path, payload):
    cfg = _settings()
    if not cfg.get("forward_events", False):
        return False
    base = str(cfg.get("url", "")).rstrip("/")
    if not base:
        return False
    token = str(os.environ.get("NWA_CENTRAL_SOC_TOKEN", cfg.get("token", "")))
    body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
    if len(body) > int(cfg.get("ingest_max_bytes", 1048576)):
        return False
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Sensor-Token"] = token
    try:
        req = Request(base + path, data=body, headers=headers, method="POST")
        with urlopen(req, timeout=float(cfg.get("timeout_seconds", 2.0))) as response:
            return 200 <= response.status < 300
    except Exception:
        return False


def publish_event(event, sensor_id="local"):
    if not isinstance(event, dict):
        return False
    payload = dict(event)
    payload["sensor_id"] = sensor_id
    try:
        _EXECUTOR.submit(_post, "/api/v1/central/events", payload)
        return True
    except RuntimeError:
        return False


def publish_heartbeat(sensor_id="local", name="local", version="unknown", capabilities=None):
    return _post("/api/v1/central/heartbeat", {
        "sensor_id": sensor_id,
        "name": name,
        "version": version,
        "capabilities": list(capabilities or []),
    })
