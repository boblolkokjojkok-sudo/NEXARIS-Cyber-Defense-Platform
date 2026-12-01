"""Machine-readable SOC dashboard telemetry derived from the live analyzer state.

This module intentionally contains no demo values. Dashboard numbers come from
current packet/flow/security state and are safe to consume from the desktop UI.
"""
from collections import Counter
import time

import state
import flow_engine
import server_monitor
import alert_manager
import incident_manager


def _flow_snapshot():
    return flow_engine.snapshot(limit=None)


def snapshot():
    now = time.time()
    flows = _flow_snapshot()
    active_cutoff = now - 60.0
    active_flows = [f for f in flows if float(f.get("last_seen", 0) or 0) >= active_cutoff]

    hosts = set()
    for flow in active_flows:
        for key in ("src_ip", "dst_ip"):
            value = flow.get(key)
            if value:
                hosts.add(str(value))

    with state.security_lock:
        sev = dict(state.security_event_counts)

    alerts = alert_manager.snapshot()
    incidents = incident_manager.snapshot()

    return {
        "session_id": state.session_id,
        "capture_mode": state.capture_mode,
        "capture_status": state.capture_status,
        "capture_active": state.capture_status in {"STARTING", "CAPTURING", "REPLAYING", "STOPPING"},
        "capture_error": state.capture_error,
        "capture_interface": state.capture_interface_name,
        "local_ip": state.local_interface_ip,
        "packets": int(state.packet_count),
        "bytes": int(state.total_bytes),
        "rx_packets": int(state.rx_packets),
        "rx_bytes": int(state.rx_bytes),
        "tx_packets": int(state.tx_packets),
        "tx_bytes": int(state.tx_bytes),
        "flows": len(flows),
        "active_flows": len(active_flows),
        "hosts": len(hosts),
        "protocols": dict(state.protocols),
        "security_events": sev,
        "security_events_total": int(sum(sev.values())),
        "alerts": len(alerts),
        "new_alerts": sum(a.get("status") == "NEW" for a in alerts),
        "high_alerts": sum(int(a.get("risk_score", 0)) >= 70 for a in alerts),
        "critical_alerts": sum(int(a.get("risk_score", 0)) >= 90 for a in alerts),
        "incidents": len(incidents),
        "open_incidents": sum(i.get("status") == "OPEN" for i in incidents),
        "servers": len(server_monitor.profiles()),
        "top_risk": sorted(alerts, key=lambda x: int(x.get("risk_score", 0)), reverse=True)[:10],
    }


def show():
    d = snapshot()
    print("\n========== SOC DASHBOARD ==========")
    print(f"Session: {d['session_id']}")
    print(f"Packets: {d['packets']}  Bytes: {d['bytes']}  Active flows: {d['active_flows']} / tracked: {d['flows']}")
    print(f"Hosts: {d['hosts']}  Servers: {d['servers']}  Alerts: {d['alerts']}  Incidents: {d['incidents']}")
    print(f"NEW alerts: {d['new_alerts']}  HIGH+: {d['high_alerts']}  CRITICAL: {d['critical_alerts']}")
    print(f"Open incidents: {d['open_incidents']}")
    print("Top risk alerts:")
    for a in d["top_risk"][:10]:
        print(f"  [{a.get('risk_label','INFO')}] {int(a.get('risk_score',0)):>3}/100 | {a.get('event_type')} | {a.get('alert_id')}")
    print("Events:", d["security_events"])
