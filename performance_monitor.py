"""Bounded performance and analyzer-health telemetry."""
from collections import deque
import threading
import time
import tracemalloc

_lock = threading.Lock()
_started = time.monotonic()
_packets = 0
_errors = 0
_total_latency = 0.0
_max_latency = 0.0
_recent_latency = deque(maxlen=500)
_stage_calls = {}
_stage_errors = {}
_memory_enabled = False


def start():
    global _started, _memory_enabled
    with _lock:
        _started = time.monotonic()
        _packets_reset()
        _memory_enabled = False
        try:
            tracemalloc.start()
            _memory_enabled = True
        except RuntimeError:
            _memory_enabled = True


def _packets_reset():
    global _packets, _errors, _total_latency, _max_latency
    _packets = 0
    _errors = 0
    _total_latency = 0.0
    _max_latency = 0.0
    _recent_latency.clear()
    _stage_calls.clear()
    _stage_errors.clear()


def reset():
    global _started, _memory_enabled
    with _lock:
        _started = time.monotonic()
        _packets_reset()
        try:
            import config_manager
            enabled = bool(config_manager.load_config().get("performance", {}).get("memory_telemetry", True))
        except Exception:
            enabled = True
        _memory_enabled = enabled
        if enabled:
            try:
                if not tracemalloc.is_tracing():
                    tracemalloc.start()
            except RuntimeError:
                _memory_enabled = False


def packet_started():
    return time.perf_counter()


def packet_finished(started, error=False):
    global _packets, _errors, _total_latency, _max_latency
    latency = max(0.0, time.perf_counter() - started)
    with _lock:
        _packets += 1
        _total_latency += latency
        _max_latency = max(_max_latency, latency)
        _recent_latency.append(latency)
        if error:
            _errors += 1


def stage(name, elapsed=None, error=False):
    with _lock:
        item = _stage_calls.setdefault(name, {"calls": 0, "errors": 0, "total_seconds": 0.0, "max_seconds": 0.0})
        item["calls"] += 1
        if elapsed is not None:
            item["total_seconds"] += max(0.0, float(elapsed))
            item["max_seconds"] = max(item["max_seconds"], float(elapsed))
        if error:
            item["errors"] += 1
            _stage_errors[name] = _stage_errors.get(name, 0) + 1


def snapshot():
    with _lock:
        uptime = max(0.0, time.monotonic() - _started)
        avg = _total_latency / _packets if _packets else 0.0
        current = None
        peak = None
        if _memory_enabled:
            try:
                current, peak = tracemalloc.get_traced_memory()
            except RuntimeError:
                pass
        return {
            "uptime_seconds": uptime,
            "packets_analyzed": _packets,
            "analysis_errors": _errors,
            "packets_per_second": _packets / uptime if uptime else 0.0,
            "avg_packet_latency_ms": avg * 1000.0,
            "max_packet_latency_ms": _max_latency * 1000.0,
            "recent_latency_p95_ms": _percentile(list(_recent_latency), 95) * 1000.0 if _recent_latency else 0.0,
            "memory_current_bytes": current,
            "memory_peak_bytes": peak,
            "stages": {k: dict(v) for k, v in _stage_calls.items()},
        }


def _percentile(values, percentile):
    if not values:
        return 0.0
    values.sort()
    index = min(len(values) - 1, max(0, int(round((percentile / 100.0) * (len(values) - 1)))))
    return values[index]
