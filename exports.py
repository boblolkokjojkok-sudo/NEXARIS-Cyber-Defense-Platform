# JSON и CSV экспорт

import csv
import json
from datetime import datetime
from pathlib import Path

import state
import baseline
import timeline
import arp_analyzer
import ipv6_analyzer
import application_analyzer
import tls_analyzer
import flow_engine
import security_analyzer
import server_monitor
import behavior_baseline
import behavioral_intelligence
import alert_manager
import incident_manager
import network_map
import analyzer_health
import quic_analyzer
import network_analytics
import process_intelligence
import host_intelligence
import investigation_engine
import soc_dashboard
import performance_monitor
import privacy
import audit_log
from security_events import event_to_dict


def _snapshot_connections(limit=1000):
    with state.stats_lock:
        items = sorted(
            state.tcp_connections.items(),
            key=lambda item: item[1].get("bytes", 0),
            reverse=True
        )[:limit]

    result = []
    for connection, data in items:
        result.append({
            "source": f"{connection[0][0]}:{connection[0][1]}",
            "destination": f"{connection[1][0]}:{connection[1][1]}",
            "state": data.get("state"),
            "packets": data.get("packets", 0),
            "bytes": data.get("bytes", 0),
            "tx_packets": data.get("tx_packets", 0),
            "tx_bytes": data.get("tx_bytes", 0),
            "rx_packets": data.get("rx_packets", 0),
            "rx_bytes": data.get("rx_bytes", 0),
            "duration": (
                max(0.0, data["last_seen"] - data["first_seen"])
                if data.get("first_seen") is not None and data.get("last_seen") is not None
                else 0.0
            ),
            "rtt_samples": len(data.get("rtt_samples", [])),
            "retransmissions": data.get("retransmissions", 0),
            "duplicate_acks": data.get("duplicate_acks", 0),
            "syn": bool(data.get("syn_seen")),
            "fin": bool(data.get("fin_initiator") or data.get("fin_responder")),
            "rst": data.get("close_reason") == "RST",
        })
    return result


def build_export():
    flow_data = flow_engine.snapshot(limit=1000)

    with state.stats_lock:
        general = {
            "packets": state.packet_count,
            "bytes": state.total_bytes,
            "rx_packets": state.rx_packets,
            "rx_bytes": state.rx_bytes,
            "tx_packets": state.tx_packets,
            "tx_bytes": state.tx_bytes,
            "protocols": dict(state.protocols),
            "top_sources": state.sources.most_common(20),
            "top_destinations": state.destinations.most_common(20),
            "top_ports": state.ports.most_common(20),
        }

        with state.security_lock:
            events = [event_to_dict(event) for event in state.security_events]
            security_summary = dict(state.security_event_counts)

        analyzer_health = {
            "errors": dict(state.analysis_errors),
            "last_errors": dict(state.analysis_last_errors),
        }

    return {
        "meta": {
            "created": datetime.now().isoformat(timespec="seconds"),
            "mode": state.capture_mode,
            "capture_started_at": state.capture_started_at,
            "interface": state.capture_interface_name,
            "local_ip": state.local_interface_ip,
            "pcap_replay": state.replay_path,
        },
        "general": general,
        "baseline": baseline.get_baseline(),
        "timeline": timeline.get_snapshot(60),
        "security": {
            "live": security_analyzer.get_security_snapshot(),
            "summary": security_summary,
            "events": events,
        },
        "analyzer_health": analyzer_health,
        "arp": arp_analyzer.get_snapshot(),
        "ipv6": ipv6_analyzer.get_snapshot(),
        "applications": application_analyzer.get_snapshot(),
        "tls": tls_analyzer.get_snapshot(),
        "tcp_connections": _snapshot_connections(),
        "flows": flow_data,
        "network_analytics": network_analytics.snapshot(),
        "process_intelligence": process_intelligence.snapshot(),
        "process_history": process_intelligence.history(1000),
        "host_intelligence": host_intelligence.snapshot(),
        "servers": server_monitor.snapshot(),
        "server_baseline": behavior_baseline.snapshot(),
        "behavioral_intelligence": behavioral_intelligence.snapshot(limit=100),
        "behavioral_anomalies": behavioral_intelligence.anomalies(100),
        "alerts": alert_manager.snapshot(),
        "incidents": incident_manager.snapshot(),
        "investigation": {"incidents": investigation_engine.list_incidents(limit=100)},
        "soc_dashboard": soc_dashboard.snapshot(),
        "network_map": network_map.snapshot(),
        "analyzer_health_v2": analyzer_health.snapshot(),
        "performance": performance_monitor.snapshot(),
        "privacy": privacy.policy(),
        "audit": {"recent": audit_log.recent(50)},
        "quic": quic_analyzer.snapshot(),
        "session_id": state.session_id,
    }


def save_json_report():
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = Path.cwd() / f"network_export_{timestamp}.json"
    path.write_text(
        json.dumps(privacy.sanitize(build_export()), ensure_ascii=False, indent=2, default=str),
        encoding="utf-8"
    )
    print(f"\nJSON сохранён: {path}")
    return str(path)


def save_csv_exports():
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = Path.cwd()

    data = build_export()

    events_path = base / f"security_events_{timestamp}.csv"
    with events_path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "timestamp", "event_type", "severity", "source_ip",
                "destination_ip", "source_port", "destination_port",
                "description", "occurrences", "first_seen", "last_seen",
                "evidence"
            ]
        )
        writer.writeheader()
        for event in data["security"]["events"]:
            writer.writerow({
                **event,
                "evidence": " | ".join(event.get("evidence", [])),
            })

    connections_path = base / f"tcp_connections_{timestamp}.csv"
    with connections_path.open("w", newline="", encoding="utf-8-sig") as file:
        rows = data["tcp_connections"]
        fields = list(rows[0].keys()) if rows else [
            "source", "destination", "state", "packets", "bytes"
        ]
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    flows_path = base / f"flows_{timestamp}.csv"
    with flows_path.open("w", newline="", encoding="utf-8-sig") as file:
        rows = data["flows"]
        fields = list(rows[0].keys()) if rows else [
            "flow_id", "protocol", "src_ip", "src_port",
            "dst_ip", "dst_port", "packets", "bytes", "state"
        ]
        writer = csv.DictWriter(file, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)

    analytics_path = base / f"network_analytics_{timestamp}.json"
    analytics_path.write_text(
        json.dumps(data["network_analytics"], ensure_ascii=False, indent=2, default=str),
        encoding="utf-8"
    )

    process_path = base / f"process_history_{timestamp}.csv"
    with process_path.open("w", newline="", encoding="utf-8-sig") as file:
        rows = data["process_history"]
        fields = list(rows[0].keys()) if rows else [
            "timestamp", "pid", "process_name", "flow_id", "protocol", "remote_ip", "remote_port"
        ]
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    hosts_path = base / f"host_intelligence_{timestamp}.csv"
    with hosts_path.open("w", newline="", encoding="utf-8-sig") as file:
        rows = data["host_intelligence"]
        fields = list(rows[0].keys()) if rows else [
            "host_id", "ip", "first_seen", "last_seen", "flows", "packets", "bytes"
        ]
        writer = csv.DictWriter(file, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)

    timeline_path = base / f"timeline_{timestamp}.csv"
    with timeline_path.open("w", newline="", encoding="utf-8-sig") as file:
        rows = data["timeline"]
        fields = list(rows[0].keys()) if rows else [
            "second", "packets", "bytes", "syn", "rst", "dns"
        ]
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print(f"CSV security events: {events_path}")
    print(f"CSV TCP connections: {connections_path}")
    print(f"CSV flows: {flows_path}")
    print(f"CSV timeline: {timeline_path}")

    return {
        "security_events": str(events_path),
        "tcp_connections": str(connections_path),
        "flows": str(flows_path),
        "network_analytics": str(analytics_path),
        "process_history": str(process_path),
        "host_intelligence": str(hosts_path),
        "timeline": str(timeline_path),
    }


def save_exports():
    return {
        "json": save_json_report(),
        "csv": save_csv_exports(),
    }
