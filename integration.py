"""Optional outbound integrations. Disabled unless explicitly configured."""
import json
from concurrent.futures import ThreadPoolExecutor
import urllib.request

import config_manager
import privacy


def config():
    return config_manager.load_config().get("integrations", {})


def enabled():
    return bool(config().get("webhook", {}).get("enabled", False))

_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="nexaris-webhook")

def send_event(event_dict):
    cfg = config().get("webhook", {})
    if not cfg.get("enabled", False):
        return False
    url = str(cfg.get("url", "")).strip()
    if not url or not url.lower().startswith(("http://", "https://")):
        return False
    payload = json.dumps(privacy.sanitize(event_dict), ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")

    def _send():
        try:
            with urllib.request.urlopen(request, timeout=float(cfg.get("timeout_seconds", 3))) as response:
                response.read(1)
        except Exception:
            pass

    try:
        _EXECUTOR.submit(_send)
        return True
    except RuntimeError:
        return False
