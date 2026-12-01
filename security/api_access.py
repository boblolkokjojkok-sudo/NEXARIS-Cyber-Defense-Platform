"""Single-host API access policy. Secrets are supplied only through environment."""
import hmac
import ipaddress
import json
import os


def authorize(address, authorization, method, path):
    """Return (HTTP status, principal); local compatibility is not authentication."""
    try:
        local = ipaddress.ip_address(address).is_loopback
    except ValueError:
        local = False
    raw = os.environ.get("NEXARIS_API_PRINCIPALS", "")
    if not raw:
        return (200, {"actor": "local", "role": "LOCAL", "authenticated": False}) if local else (403, None)
    try:
        principals = json.loads(raw)
        if not isinstance(principals, list) or not principals:
            return 503, None
        tokens = set()
        actors = set()
        for entry in principals:
            if (not isinstance(entry, dict) or entry.get("role") not in {"VIEWER", "ANALYST", "RESPONDER", "ADMIN"}
                    or not isinstance(entry.get("actor"), str) or not entry["actor"].strip()
                    or not isinstance(entry.get("token"), str) or len(entry["token"]) < 32
                    or entry["token"] in tokens or entry["actor"] in actors):
                return 503, None
            tokens.add(entry["token"])
            actors.add(entry["actor"])
    except (ValueError, TypeError):
        return 503, None
    token = authorization[7:] if authorization.startswith("Bearer ") else ""
    principal = None
    for entry in principals:
        if hmac.compare_digest(token.encode("utf-8"), entry["token"].encode("utf-8")):
            principal = {"actor": entry["actor"], "role": entry["role"], "authenticated": True}
    if principal is None:
        return 401, None
    allowed = method == "GET" or principal["role"] == "ADMIN"
    if method == "POST":
        if path == "/api/v1/cases" or path.startswith("/api/v1/cases/"):
            allowed = principal["role"] in {"ANALYST", "ADMIN"}
        elif path in {"/api/v1/capture/start", "/api/v1/capture/stop"}:
            allowed = principal["role"] == "ADMIN"
        elif path == "/api/v1/response/actions" or path.startswith("/api/v1/response/actions/"):
            allowed = principal["role"] in {"RESPONDER", "ADMIN"}
    return (200 if allowed else 403), principal
