"""Best-effort Windows/local process correlation.

A process is reported as MATCHED only when the local socket tuple resolves to
exactly one psutil connection. Ambiguous and unavailable cases remain UNKNOWN.
"""
import time
import threading
import config_manager

try:
    import psutil
except Exception:
    psutil = None

CACHE_TTL = 2.0
_lock = threading.RLock()
_cache_time = 0.0
_cache = {}
_last_refresh_error = None


def reset():
    global _cache_time, _cache, _last_refresh_error
    with _lock:
        _cache_time = 0.0
        _cache = {}
        _last_refresh_error = None


def _refresh():
    global _cache_time, _cache, _last_refresh_error
    now = time.monotonic()
    with _lock:
        if psutil is None:
            _last_refresh_error = "psutil unavailable"
            return
        if now - _cache_time < CACHE_TTL:
            return
        data = {}
        try:
            for c in psutil.net_connections(kind="inet"):
                if not c.laddr:
                    continue
                li, lp = str(c.laddr.ip), int(c.laddr.port)
                rip = rp = None
                if c.raddr:
                    rip, rp = str(c.raddr.ip), int(c.raddr.port)
                proto = "TCP" if c.type == getattr(__import__("socket"), "SOCK_STREAM") else "UDP"
                item = {
                    "pid": c.pid,
                    "status": c.status,
                    "local_ip": li,
                    "local_port": lp,
                    "remote_ip": rip,
                    "remote_port": rp,
                    "protocol": proto,
                }
                data.setdefault(((li, lp), (rip, rp), proto), []).append(item)
                data.setdefault(((li, lp), None, proto), []).append(item)
        except Exception as error:
            _last_refresh_error = str(error)
            data = {}
        else:
            _last_refresh_error = None
        _cache = data
        _cache_time = now


def _process_details(pid):
    if pid is None or psutil is None:
        return None
    try:
        process = psutil.Process(pid)
        with process.oneshot():
            parent_pid = process.ppid()
            parent_name = "UNKNOWN"
            try:
                if parent_pid:
                    parent_name = psutil.Process(parent_pid).name()
            except Exception:
                pass
            return {
                "process_name": process.name(),
                "executable": process.exe(),
                "parent_pid": parent_pid,
                "parent_name": parent_name,
                "username": "UNKNOWN",  # deliberately not collected by default
                "create_time": process.create_time(),
            }
    except Exception:
        return None


def correlate(local_ip, local_port, remote_ip, remote_port, protocol):
    _refresh()
    if psutil is None:
        return {"status": "UNKNOWN", "reason": "psutil unavailable"}

    proto = str(protocol).upper()
    try:
        local_port = int(local_port)
        remote_port = int(remote_port)
    except (TypeError, ValueError):
        return {"status": "UNKNOWN", "reason": "invalid socket tuple"}

    exact_key = (
        (str(local_ip), local_port),
        (str(remote_ip), remote_port),
        proto,
    )
    candidates = list(_cache.get(exact_key, []))
    if not candidates:
        candidates = list(_cache.get(((str(local_ip), local_port), None, proto), []))
        if remote_ip is not None:
            candidates = [
                item for item in candidates
                if item.get("remote_ip") in (None, str(remote_ip))
                and item.get("remote_port") in (None, remote_port)
            ]

    # Multiple sockets may legitimately share a local endpoint (especially UDP).
    if len(candidates) != 1:
        return {
            "status": "UNKNOWN",
            "reason": "no deterministic process match" if not candidates else "ambiguous process match",
            "candidate_count": len(candidates),
            "local_ip": str(local_ip),
            "local_port": local_port,
            "remote_ip": str(remote_ip) if remote_ip else None,
            "remote_port": remote_port,
            "protocol": proto,
        }

    item = dict(candidates[0])
    details = _process_details(item.get("pid"))
    if not details:
        item.update({"status": "UNKNOWN", "reason": "process metadata unavailable"})
        return item
    item.update(details)
    try:
        if not config_manager.load_config().get("privacy", {}).get("store_process_executable", True):
            item["executable"] = "REDACTED"
    except Exception:
        pass
    item["status"] = "MATCHED"
    return item


def snapshot():
    """Return current cached local sockets for diagnostics."""
    _refresh()
    with _lock:
        rows = []
        seen = set()
        for items in _cache.values():
            for item in items:
                key = (item.get("pid"), item.get("local_ip"), item.get("local_port"), item.get("remote_ip"), item.get("remote_port"), item.get("protocol"))
                if key in seen:
                    continue
                seen.add(key)
                row = dict(item)
                details = _process_details(row.get("pid"))
                if details:
                    row.update(details)
                rows.append(row)
        return rows


def health():
    _refresh()
    with _lock:
        return {
            "available": psutil is not None,
            "cached_connections": len(snapshot()) if psutil is not None else 0,
            "cache_age_seconds": max(0.0, time.monotonic() - _cache_time) if _cache_time else None,
            "last_refresh_error": _last_refresh_error,
        }
