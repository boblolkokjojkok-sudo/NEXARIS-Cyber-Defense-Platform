"""Analyzer health checks."""
import threading
import state
import performance_monitor


def snapshot():
    return {
        "running": state.running,
        "analysis_errors": dict(state.analysis_errors),
        "last_errors": dict(state.analysis_last_errors),
        "threads": threading.active_count(),
        "memory_bounded": {"security_events": state.security_events.maxlen},
        "performance": performance_monitor.snapshot(),
    }


def show():
    d = snapshot()
    print("\nANALYZER HEALTH")
    print(f"Running: {d['running']}")
    print(f"Threads: {d['threads']}")
    print(f"Errors: {d['analysis_errors'] or 'none'}")
    print(f"Last errors: {d['last_errors'] or 'none'}")
    p = d["performance"]
    print(f"Packets analyzed: {p['packets_analyzed']}")
    print(f"Packet latency avg/max: {p['avg_packet_latency_ms']:.3f}/{p['max_packet_latency_ms']:.3f} ms")
