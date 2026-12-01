"""Central privacy/redaction policy. Payload storage remains disabled by default."""
import copy
import config_manager

SENSITIVE_KEYS = {"payload", "raw_payload", "raw_packet", "password", "token", "secret", "authorization", "cookie"}


def policy():
    cfg = config_manager.load_config().get("privacy", {})
    return {
        "store_payload": bool(cfg.get("store_payload", False)),
        "store_process_executable": bool(cfg.get("store_process_executable", True)),
        "redact_sensitive_fields": bool(cfg.get("redact_sensitive_fields", True)),
    }


def sanitize(value):
    p = policy()
    return _sanitize(value, p)


def _sanitize(value, p):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            key_l = str(key).lower()
            if not p["store_payload"] and key_l in {"payload", "raw_payload", "raw_packet"}:
                result[key] = "NOT_STORED"
            elif p["redact_sensitive_fields"] and any(marker in key_l for marker in ("password", "token", "secret", "authorization", "cookie")):
                result[key] = "REDACTED"
            elif key_l == "executable" and not p["store_process_executable"]:
                result[key] = "REDACTED"
            else:
                result[key] = _sanitize(item, p)
        return result
    if isinstance(value, list):
        return [_sanitize(x, p) for x in value]
    if isinstance(value, tuple):
        return [_sanitize(x, p) for x in value]
    return copy.deepcopy(value)
