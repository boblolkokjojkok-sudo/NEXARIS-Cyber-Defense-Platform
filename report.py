# текстовый отчёт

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
import server_monitor
import behavioral_intelligence
import behavior_baseline
import alert_manager
import incident_manager
import quic_analyzer
import network_analytics
import process_intelligence
import host_intelligence
import investigation_engine
import soc_dashboard
from security_events import format_event
from security_analyzer import get_security_snapshot


def format_bytes(value):
    value = float(value)
    units = ["B", "KB", "MB", "GB"]
    for unit in units:
        if value < 1024:
            return f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} TB"


def _tcp_duration(data):
    if data.get("first_seen") is None or data.get("last_seen") is None:
        return 0.0
    return max(0.0, data["last_seen"] - data["first_seen"])


def build_report():
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    baseline_data = baseline.get_baseline()
    security_data = get_security_snapshot()
    arp_data = arp_analyzer.get_snapshot()
    ipv6_data = ipv6_analyzer.get_snapshot()
    app_data = application_analyzer.get_snapshot()
    tls_data = tls_analyzer.get_snapshot()
    timeline_data = timeline.get_snapshot(60)
    flow_data = flow_engine.snapshot(limit=100)

    with state.stats_lock:
        total_packets = state.packet_count
        total_bytes = state.total_bytes
        rx_packets = state.rx_packets
        rx_bytes = state.rx_bytes
        tx_packets = state.tx_packets
        tx_bytes = state.tx_bytes
        protocols = state.protocols.most_common()
        tcp_flags = state.tcp_flags.most_common()
        sources = state.sources.most_common(10)
        destinations = state.destinations.most_common(10)
        ports = state.ports.most_common(10)
        all_tcp_connections = list(state.tcp_connections.items())
        tcp_connections = sorted(
            all_tcp_connections,
            key=lambda item: item[1]["bytes"],
            reverse=True
        )[:20]
        tcp_events = state.tcp_events.copy()

    with state.security_lock:
        events = sorted(
            list(state.security_events),
            key=lambda event: getattr(event, "created_at", 0.0),
            reverse=True
        )
        event_counts = state.security_event_counts.copy()
        top_source_packets = state.security_source_packets.most_common(10)
        top_source_connections = state.security_source_connections.copy()
        top_destination_packets = state.security_destination_packets.most_common(10)
        top_destination_connections = state.security_destination_connections.copy()
        top_port_packets = state.security_port_packets.most_common(10)
        top_port_connections = state.security_port_connections.copy()
        source_bytes = state.security_source_bytes.copy()
        destination_bytes = state.security_destination_bytes.copy()
        port_bytes = state.security_port_bytes.copy()
        port_protocols = {
            port: counter.copy()
            for port, counter in state.security_port_protocols.items()
        }
        dns_packets = state.security_dns_packets
        dns_queries = state.security_dns_queries
        dns_responses = state.security_dns_responses
        dns_names = state.security_dns_query_names.most_common(10)
        dns_types = state.security_dns_query_types.most_common(10)
        icmp_packets = state.security_icmp_packets
        icmp_requests = state.security_icmp_echo_requests
        icmp_replies = state.security_icmp_echo_replies
        icmp_types = state.security_icmp_types.most_common(10)
        http_packets = state.security_http_packets
        https_packets = state.security_https_packets
        http_methods = state.security_http_methods.most_common(10)
        http_hosts = state.security_http_hosts.most_common(10)

    lines = []
    lines.append("NETWORK TRAFFIC REPORT")
    lines.append(f"Mode: {state.capture_mode}")
    lines.append(f"Capture time: {state.capture_started_at or 'N/A'}")
    lines.append(f"Created: {now}")
    lines.append(f"Interface: {state.capture_interface_name or 'N/A'}")
    lines.append(f"Local IPv4: {state.local_interface_ip or 'N/A'}")
    lines.append(f"Local IPv6: {state.local_interface_ipv6 or 'N/A'}")
    lines.append(f"Replay PCAP: {state.replay_path or 'N/A'}")
    lines.append("=" * 80)

    lines.append("\nGENERAL STATISTICS")
    lines.append(f"Packets: {total_packets}")
    lines.append(f"Bytes: {total_bytes}")
    lines.append(f"RX: {format_bytes(rx_bytes)} ({rx_packets} packets)")
    lines.append(f"TX: {format_bytes(tx_bytes)} ({tx_packets} packets)")

    lines.append("\nPROTOCOLS")
    for protocol, count in protocols:
        lines.append(f"  {protocol}: {count}")

    dashboard = soc_dashboard.snapshot()
    lines.append("\nSOC OVERVIEW")
    lines.append(f"  Alerts: {dashboard['alerts']} | NEW: {dashboard['new_alerts']} | HIGH+: {dashboard['high_alerts']} | CRITICAL: {dashboard['critical_alerts']}")
    lines.append(f"  Incidents: {dashboard['incidents']} | Open: {dashboard['open_incidents']}")

    lines.append("\nINVESTIGATION INDEX")
    for incident in investigation_engine.list_incidents(limit=20):
        lines.append(f"  {incident['incident_id']} | {incident['status']} | {incident['risk_label']} {incident['risk_score']}/100 | {incident['title']}")

    lines.append("\nFLOW ENGINE")
    lines.append(f"  Observed flows: {len(flow_engine.snapshot())}")
    for flow in flow_data:
        lines.append(
            f"  {flow['protocol']} {flow['src_ip']}:{flow['src_port']} <-> "
            f"{flow['dst_ip']}:{flow['dst_port']} | "
            f"packets {flow['packets']} | bytes {format_bytes(flow['bytes'])} | "
            f"state {flow['state']} | id {flow['flow_id']}"
        )

    lines.append("\nTLS METADATA FINGERPRINTS")
    for fp, count in tls_data.get("metadata_fingerprints", [])[:20]:
        lines.append(f"  {fp}: {count}")

    analytics = network_analytics.snapshot()
    lines.append("\nADVANCED NETWORK ANALYTICS")
    lines.append(f"  Packets/sec: {analytics['packets_per_sec']:.2f}")
    lines.append(f"  Bytes/sec: {format_bytes(analytics['bytes_per_sec'])}/s")
    lines.append(f"  Connection churn/min: {analytics['connection_churn_per_minute']:.2f}")
    lines.append(f"  Idle flows: {analytics['idle_flow_count']}")
    lines.append("  Entropy:")
    for name, value in analytics["entropy"].items():
        lines.append(f"    {name}: {value:.3f}")
    burst = analytics["traffic_burst"]
    lines.append(
        f"  Traffic burst ({burst['window_seconds']}s): "
        f"{'OBSERVED' if burst['detected'] else 'not observed'} | "
        f"packets={burst['packets']} | bytes={format_bytes(burst['bytes'])}"
    )
    lines.append("  Packet size distribution:")
    for bucket, count in analytics["packet_size_distribution"]:
        lines.append(f"    {bucket}: {count}")
    lines.append("  Direction packets:")
    for direction, count in analytics["direction_packets"]:
        lines.append(f"    {direction}: {count}")

    q = quic_analyzer.snapshot()
    lines.append("\nQUIC / HTTP3")
    lines.append(f"  Possible QUIC packets: {q['packets']}")
    lines.append(f"  Long headers: {q['long_headers']}")
    lines.append(f"  Versions observed: {q['versions']}")

    lines.append("\nHOST INTELLIGENCE")
    for host in host_intelligence.snapshot()[:20]:
        lines.append(
            f"  {host['ip']} | flows={host['flows']} | packets={host['packets']} | "
            f"bytes={format_bytes(host['bytes'])}"
        )
        lines.append(f"    Protocols: {host['protocols']}")
        lines.append(f"    Peers: {host['peers'][:10]}")

    lines.append("\nPROCESS INTELLIGENCE")
    processes = process_intelligence.snapshot()
    if processes:
        for proc in processes[:20]:
            lines.append(
                f"  PID {proc['pid']} | {proc['process_name']} | "
                f"flows={proc['flows']} | packets={proc['packets']} | "
                f"bytes={format_bytes(proc['bytes'])}"
            )
            lines.append(f"    Executable: {proc['executable']}")
            lines.append(f"    Parent: {proc.get('parent_pid')} / {proc.get('parent_name', 'UNKNOWN')}")
            lines.append(f"    Remote IPs: {proc['remote_ips'][:10]}")
            lines.append(f"    Remote ports: {proc['remote_ports'][:10]}")
    else:
        lines.append("  No deterministic process correlations observed.")

    lines.append("\nSERVER MONITORING")
    profiles = server_monitor.snapshot()
    if profiles:
        for item in profiles:
            p = item["profile"]; o = item["observed"]
            lines.append(f"  {p['server_id']} | {p['name']} | {p['direction']} | flows={o['flows']} packets={o['packets']}")
            lines.append(f"    Clients: {o['clients']}")
            lines.append(f"    Ports: {o['ports']}")
            lines.append(f"    Protocols: {o['protocols']}")
    else:
        lines.append("  No explicit server profiles configured.")

    lines.append("\nALERTS")
    for alert in alert_manager.snapshot()[:20]:
        lines.append(f"  [{alert['severity']}] {alert['status']} {alert['event_type']} x{alert['occurrences']}")

    lines.append("\nINCIDENTS")
    for incident in incident_manager.snapshot()[:20]:
        lines.append(f"  [{incident['severity']}] {incident['status']} {incident['title']} | alerts={len(incident['alert_ids'] or [])}")

    lines.append("\nBEHAVIORAL INTELLIGENCE")
    behavioral = behavioral_intelligence.snapshot(limit=10)
    for kind in ("host", "process", "server"):
        lines.append(f"  {kind.title()} profiles: {len(behavioral.get(kind, []))}")
    lines.append(f"  Recent behavioral anomalies: {len(behavioral_intelligence.anomalies(50))}")

    lines.append("\nBASELINE")
    for key, label in (
        ("window_seconds", "Window"),
        ("packets_per_sec", "Packets/sec"),
        ("bytes_per_sec", "Bytes/sec"),
        ("tcp_connections_per_min", "TCP connections/min"),
        ("udp_flows_per_min", "UDP flows/min"),
        ("unique_destinations", "Unique destinations"),
        ("unique_ports", "Unique ports"),
        ("icmp_packets", "ICMP packets"),
        ("arp_packets", "ARP packets"),
        ("ipv6_packets", "IPv6 packets"),
        ("dns_packets", "DNS packets"),
    ):
        value = baseline_data.get(key, 0)
        if key == "bytes_per_sec":
            value = format_bytes(value) + "/s"
        elif isinstance(value, float):
            value = f"{value:.2f}"
        lines.append(f"  {label}: {value}")

    lines.append("\nTRAFFIC TIMELINE")
    lines.append("  Time       Packets    Bytes     TCP UDP SYN RST DNS TLS HTTP")
    for item in timeline_data:
        stamp = datetime.fromtimestamp(item["second"]).strftime("%H:%M:%S")
        lines.append(
            f"  {stamp}   {item['packets']:>7}  {format_bytes(item['bytes']):>9}  "
            f"{item['tcp']:>3} {item['udp']:>3} {item['syn']:>3} {item['rst']:>3} "
            f"{item['dns']:>3} {item['tls']:>3} {item['http']:>4}"
        )

    peaks = timeline.get_peaks(60)
    lines.append("  PEAKS")
    for key, label, field in ((
        "packets", "Packets", "packets"),
        ("bytes", "Bytes", "bytes"),
        ("syn", "SYN", "syn"),
        ("rst", "RST", "rst"),
    ):
        item = peaks.get(key)
        if item is None:
            continue
        stamp = datetime.fromtimestamp(item["second"]).strftime("%H:%M:%S")
        value = format_bytes(item[field]) if field == "bytes" else item[field]
        lines.append(f"    {label}: {stamp} / {value}")

    lines.append("\nLIVE SECURITY")
    for key in (
        "packets_per_sec", "bytes_per_sec", "tcp_connections",
        "syn_per_sec", "rst_per_sec", "synack_per_sec",
        "completed_per_sec", "unique_hosts", "unique_ports",
        "syn_packets", "completed_handshakes", "incomplete_handshakes",
        "rst_after_syn", "syn_success_ratio"
    ):
        value = security_data.get(key, 0)
        if "bytes" in key:
            value = format_bytes(value) + "/s"
        elif isinstance(value, float):
            value = f"{value:.2f}"
        lines.append(f"  {key}: {value}")

    lines.append("\nSECURITY SUMMARY")
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        lines.append(f"  {severity}: {event_counts.get(severity, 0)}")

    with state.stats_lock:
        analyzer_errors = state.analysis_errors.copy()
        analyzer_last_errors = dict(state.analysis_last_errors)

    lines.append("\nANALYZER HEALTH")
    lines.append(f"  Total module errors: {sum(analyzer_errors.values())}")
    if analyzer_errors:
        for name, count in analyzer_errors.most_common():
            lines.append(f"  {name}: {count}")
            if name in analyzer_last_errors:
                lines.append(f"    Last error: {analyzer_last_errors[name]}")
    else:
        lines.append("  No module errors recorded.")

    lines.append("\nSECURITY EVENT TYPES")
    type_counts = {}
    for event in events:
        type_counts[event.event_type] = type_counts.get(event.event_type, 0) + getattr(event, "occurrences", 1)
    for event_type, count in sorted(type_counts.items(), key=lambda item: item[1], reverse=True)[:15]:
        lines.append(f"  {event_type}: {count}")

    lines.append("\nSECURITY EVENTS")
    if events:
        for event in events:
            lines.append(format_event(event))
            lines.append("")
    else:
        lines.append("  No security events recorded.")

    lines.append("\nTOP SOURCE IP")
    for ip, count in top_source_packets:
        lines.append(
            f"  {ip}: {count} packets / {format_bytes(source_bytes[ip])} / "
            f"connections {top_source_connections.get(ip, 0)}"
        )

    lines.append("\nTOP DESTINATION IP")
    for ip, count in top_destination_packets:
        lines.append(
            f"  {ip}: {count} packets / {format_bytes(destination_bytes[ip])} / "
            f"connections {top_destination_connections.get(ip, 0)}"
        )

    lines.append("\nTOP PORTS")
    for port, count in top_port_packets:
        counter = port_protocols.get(port)
        proto = ",".join(protocol for protocol, _ in counter.most_common()) if counter is not None else ""
        lines.append(
            f"  {port}: {count} packets / {proto or 'UNKNOWN'} / "
            f"connections {top_port_connections.get(port, 0)} / "
            f"bytes {format_bytes(port_bytes[port])}"
        )

    lines.append("\nAPPLICATION PROTOCOLS")
    for name, count in app_data["packets"]:
        bytes_count = dict(app_data["bytes"]).get(name, 0)
        lines.append(f"  {name}: {count} packets / {format_bytes(bytes_count)}")
    if app_data["dhcp_types"]:
        lines.append("  DHCP messages:")
        for name, count in app_data["dhcp_types"]:
            lines.append(f"    {name}: {count}")

    lines.append("\nTLS")
    lines.append(f"  Packets: {tls_data['packets']}")
    lines.append(f"  ClientHello: {tls_data['client_hellos']}")
    lines.append(f"  ServerHello: {tls_data['server_hellos']}")
    lines.append(f"  Handshake pairs: {tls_data['completed_handshakes']}")
    lines.append("  Offered versions:")
    for name, count in tls_data["offered_versions"]:
        lines.append(f"    {name}: {count}")
    lines.append("  Negotiated versions:")
    for name, count in tls_data["negotiated_versions"]:
        lines.append(f"    {name}: {count}")
    for name, count in tls_data["sni"][:20]:
        lines.append(f"  SNI {name}: {count}")
    lines.append("  Offered ALPN:")
    for name, count in tls_data["alpn"][:10]:
        lines.append(f"    {name}: {count}")
    lines.append("  Negotiated ALPN:")
    if tls_data["negotiated_alpn"]:
        for name, count in tls_data["negotiated_alpn"][:10]:
            lines.append(f"    {name}: {count}")
    else:
        lines.append("    No negotiated ALPN observed in visible handshake data.")
    if tls_data.get("tls13_alpn_unobservable", 0):
        lines.append(
            "    TLS 1.3 sessions with ALPN not passively observable: "
            f"{tls_data['tls13_alpn_unobservable']}"
        )
    lines.append("  Offered ciphers:")
    for name, count in tls_data["offered_ciphers"][:10]:
        lines.append(f"    {name}: {count}")
    lines.append("  Negotiated ciphers:")
    for name, count in tls_data["negotiated_ciphers"][:10]:
        lines.append(f"    {name}: {count}")

    lines.append("\nDNS")
    lines.append(f"  Packets: {dns_packets}")
    lines.append(f"  Queries: {dns_queries}")
    lines.append(f"  Responses: {dns_responses}")
    for name, count in dns_names:
        lines.append(f"  Query {name}: {count}")
    for qtype, count in dns_types:
        lines.append(f"  Type {qtype}: {count}")

    lines.append("\nICMP")
    lines.append(f"  Packets: {icmp_packets}")
    lines.append(f"  Echo Request: {icmp_requests}")
    lines.append(f"  Echo Reply: {icmp_replies}")
    for key, count in icmp_types:
        lines.append(f"  Type/Code {key}: {count}")

    lines.append("\nARP")
    lines.append(f"  Packets: {arp_data['packets']}")
    lines.append(f"  Requests: {arp_data['requests']}")
    lines.append(f"  Replies: {arp_data['replies']}")
    for ip, macs in list(arp_data["ip_mappings"].items())[:20]:
        lines.append(f"  {ip}: {', '.join(macs)}")

    lines.append("\nIPv6")
    lines.append(f"  Packets: {ipv6_data['packets']}")
    lines.append(f"  Bytes: {format_bytes(ipv6_data['bytes'])}")
    for protocol, count in ipv6_data["protocols"]:
        lines.append(f"  {protocol}: {count}")
    for ip, count in ipv6_data["sources"][:10]:
        lines.append(f"  Source {ip}: {count}")

    lines.append("\nTCP RELIABILITY")
    total_data_segments = sum(data.get("data_segments", 0) for _, data in all_tcp_connections)
    total_retransmissions = sum(data.get("retransmissions", 0) for _, data in all_tcp_connections)
    total_duplicate_acks = sum(data.get("duplicate_acks", 0) for _, data in all_tcp_connections)
    lines.append(f"  Data segments: {total_data_segments}")
    lines.append(f"  Retransmissions: {total_retransmissions}")
    lines.append(f"  Duplicate ACK: {total_duplicate_acks}")

    rtt_values = [sample for _, data in all_tcp_connections for sample in data.get("rtt_samples", [])]
    lines.append("\nRTT")
    if rtt_values:
        lines.append(f"  Samples: {len(rtt_values)}")
        lines.append(f"  Min: {min(rtt_values) * 1000:.2f} ms")
        lines.append(f"  Avg: {sum(rtt_values) / len(rtt_values) * 1000:.2f} ms")
        lines.append(f"  Max: {max(rtt_values) * 1000:.2f} ms")
    else:
        lines.append("  Samples: 0")

    lines.append("\nTCP EVENTS")
    for key, value in tcp_events.most_common():
        lines.append(f"  {key}: {value}")

    lines.append("\nTOP TCP CONNECTIONS")
    for connection, data in tcp_connections:
        duration = _tcp_duration(data)
        rate = data["bytes"] / duration if duration >= 0.05 else 0
        left = connection[0]
        right = connection[1]
        lines.append(
            f"  {left[0]}:{left[1]} <-> {right[0]}:{right[1]} "
            f"state={data['state']} packets={data['packets']} "
            f"bytes={data['bytes']} tx={data['tx_bytes']} rx={data['rx_bytes']} "
            f"duration={duration:.2f}s rate={format_bytes(rate)}/s "
            f"rtt={len(data.get('rtt_samples', []))} "
            f"retrans={data.get('retransmissions', 0)} "
            f"dup_ack={data.get('duplicate_acks', 0)}"
        )

    lines.append("\nHTTP / HTTPS")
    lines.append(f"  HTTP packets: {http_packets}")
    lines.append(f"  HTTPS packets: {https_packets}")
    for method, count in http_methods:
        lines.append(f"  HTTP method {method}: {count}")
    for host, count in http_hosts:
        lines.append(f"  HTTP host {host}: {count}")

    return "\n".join(lines)


def save_report():
    text = build_report()
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = Path.cwd() / f"report_{timestamp}.txt"
    path.write_text(text, encoding="utf-8")

    state.last_report_path = str(path)
    print(f"\nОтчёт сохранён: {path}")
    return str(path)
