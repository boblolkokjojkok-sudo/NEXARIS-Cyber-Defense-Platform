from collections import Counter
import time
import state
import flow_engine
import baseline
import security_analyzer
import timeline
import dashboard
import arp_analyzer
import ipv6_analyzer
import application_analyzer
import tls_analyzer
import server_monitor
import alert_manager
import incident_manager
import analyzer_health
import network_analytics
import behavioral_intelligence

from filters import show_filter
from tcp_analyzer import get_handshake_status, get_tcp_close_reason


def format_bytes(value):
    value = float(value)
    units = ["B", "KB", "MB", "GB"]
    for unit in units:
        if value < 1024:
            return f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} TB"


def format_speed(value):
    return format_bytes(value)


def show_live_security():
    security = security_analyzer.get_security_snapshot()
    base = baseline.get_baseline()

    with state.security_lock:
        event_counts = state.security_event_counts.copy()
        recent_events = sorted(
            list(state.security_events),
            key=lambda event: getattr(event, "created_at", 0.0),
            reverse=True
        )[:8]

        by_type = Counter()
        for event in state.security_events:
            by_type[event.event_type] += getattr(event, "occurrences", 1)

    print("\nLIVE SECURITY")
    print(f"  Packets/sec:       {security['packets_per_sec']:.2f}")
    print(f"  Bytes/sec:         {format_speed(security['bytes_per_sec'])}/s")
    print(f"  TCP flows:         {security['tcp_connections']}")
    print(f"  SYN/sec:           {security['syn_per_sec']:.2f}")
    print(f"  RST/sec:           {security['rst_per_sec']:.2f}")
    print(f"  SYN packets:       {security['syn_packets']}")
    print(f"  Handshakes OK:     {security['completed_handshakes']}")
    print(f"  Incomplete:        {security['incomplete_handshakes']}")
    print(f"  SYN success:       {security['syn_success_ratio']:.1f}%")
    print(f"  RST after SYN:     {security['rst_after_syn']}")
    print(f"  Unique hosts:      {security['unique_hosts']}")
    print(f"  Unique ports:      {security['unique_ports']}")

    print("\nBASELINE")
    print(f"  Window:            {base['window_seconds']} sec")
    print(f"  Packets/sec:       {base['packets_per_sec']:.2f}")
    print(f"  Bytes/sec:         {format_speed(base['bytes_per_sec'])}/s")
    print(f"  TCP/min:           {base['tcp_connections_per_min']:.2f}")
    print(f"  UDP/min:           {base['udp_flows_per_min']:.2f}")
    print(f"  Destinations:      {base['unique_destinations']}")
    print(f"  Ports:             {base['unique_ports']}")
    print(f"  ICMP packets:      {base['icmp_packets']}")
    print(f"  ARP packets:       {base.get('arp_packets', 0)}")
    print(f"  IPv6 packets:      {base.get('ipv6_packets', 0)}")

    print("\nSECURITY SUMMARY")
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        print(f"  {severity:8}: {event_counts.get(severity, 0)}")

    try:
        import risk_engine
        risk_stats = risk_engine.snapshot()
        print("\nRISK PRIORITY")
        print(f"  Scored events:    {risk_stats["events_scored"]}")
        print(f"  High priority:    {risk_stats["high_priority"]}")
        print(f"  Critical:         {risk_stats["critical"]}")
    except Exception:
        pass

    if by_type:
        print("\nSECURITY EVENT TYPES")
        for event_type, count in by_type.most_common(8):
            print(f"  {event_type:35} {count}")

    print("\nRECENT SECURITY EVENTS")
    if recent_events:
        for event in recent_events:
            occurrence = getattr(event, "occurrences", 1)
            suffix = f" x{occurrence}" if occurrence > 1 else ""
            print(f"  [{event.severity}] {event.event_type}{suffix}")
            if event.source_ip is not None:
                print(f"    Source: {event.source_ip}")
            if event.destination_ip is not None:
                print(f"    Destination: {event.destination_ip}")
            if event.evidence:
                print(f"    Evidence: {event.evidence[0]}")
    else:
        print("  Нет security events")


def show_live_top_talkers(limit=5):
    with state.security_lock:
        top_sources = state.security_source_packets.most_common(limit)
        top_destinations = state.security_destination_packets.most_common(limit)
        top_ports = state.security_port_packets.most_common(limit)

        source_bytes = state.security_source_bytes.copy()
        destination_bytes = state.security_destination_bytes.copy()
        source_connections = state.security_source_connections.copy()
        destination_connections = state.security_destination_connections.copy()
        port_bytes = state.security_port_bytes.copy()
        port_protocols = {
            port: counter.copy()
            for port, counter in state.security_port_protocols.items()
        }

    print("\nTOP SOURCE IP")
    for ip, packets in top_sources:
        print(
            f"  {ip:39} "
            f"Packets {packets:<7} "
            f"Bytes {format_bytes(source_bytes[ip]):>10} "
            f"Connections {source_connections.get(ip, 0):<5}"
        )

    print("\nTOP DESTINATION IP")
    for ip, packets in top_destinations:
        print(
            f"  {ip:39} "
            f"Packets {packets:<7} "
            f"Bytes {format_bytes(destination_bytes[ip]):>10} "
            f"Connections {destination_connections.get(ip, 0):<5}"
        )

    print("\nTOP PORTS")
    for port, packets in top_ports:
        protocols = ",".join(
            protocol
            for protocol, _ in port_protocols.get(port, Counter()).most_common()
        )
        print(
            f"  {port:<6} "
            f"{protocols or 'UNKNOWN':<8} "
            f"Packets {packets:<7} "
            f"Bytes {format_bytes(port_bytes[port]):>10}"
        )


def show_application_stats():
    data = application_analyzer.get_snapshot()
    print("\nAPPLICATION PROTOCOLS")
    if data["packets"]:
        for name, count in data["packets"][:15]:
            bytes_count = dict(data["bytes"]).get(name, 0)
            print(f"  {name:10} packets {count:<7} bytes {format_bytes(bytes_count):>10}")
    else:
        print("  Нет данных")

    if data["dhcp_types"]:
        print("  DHCP messages:")
        for name, count in data["dhcp_types"]:
            print(f"    {name:10} {count}")


def show_tls_stats():
    data = tls_analyzer.get_snapshot()
    print("\nTLS")
    print(f"  TLS packets:          {data['packets']}")
    print(f"  ClientHello:          {data['client_hellos']}")
    print(f"  ServerHello:          {data['server_hellos']}")
    print(f"  Handshake pairs:      {data['completed_handshakes']}")

    print("  Offered versions:")
    for name, count in data["offered_versions"][:10]:
        print(f"    {name:10} {count}")

    print("  Negotiated versions:")
    for name, count in data["negotiated_versions"][:10]:
        print(f"    {name:10} {count}")

    print("  Negotiated ALPN:")
    if data["negotiated_alpn"]:
        for name, count in data["negotiated_alpn"][:10]:
            print(f"    {name:10} {count}")
    else:
        print("    not observed")
    if data.get("tls13_alpn_unobservable", 0):
        print(
            "  TLS 1.3 ALPN not passively observable: "
            f"{data['tls13_alpn_unobservable']}"
        )

    print("  SNI:")
    for name, count in data["sni"][:10]:
        print(f"    {name:35} {count}")

    print("  Offered ALPN:")
    for name, count in data["alpn"][:10]:
        print(f"    {name:10} {count}")

    print("  Negotiated ALPN:")
    if data["negotiated_alpn"]:
        for name, count in data["negotiated_alpn"][:10]:
            print(f"    {name:10} {count}")
    elif any(name == "TLS 1.3" for name, _ in data.get("negotiated_versions", [])):
        print("    Not observable passively for TLS 1.3")
    else:
        print("    Нет данных")

    print("  Offered ciphers:")
    for name, count in data["offered_ciphers"][:10]:
        print(f"    {name:10} {count}")

    print("  Negotiated ciphers:")
    for name, count in data["negotiated_ciphers"][:10]:
        print(f"    {name:10} {count}")


def show_network_layers():
    arp = arp_analyzer.get_snapshot()
    ipv6 = ipv6_analyzer.get_snapshot()

    print("\nARP")
    print(f"  Packets: {arp['packets']}")
    print(f"  Requests: {arp['requests']}")
    print(f"  Replies:  {arp['replies']}")
    anomalies = {
        ip: macs
        for ip, macs in arp["ip_mappings"].items()
        if len(macs) > 1
    }
    if anomalies:
        print("  Multiple MAC mappings:")
        for ip, macs in list(anomalies.items())[:10]:
            print(f"    {ip}: {', '.join(macs)}")

    print("\nIPv6")
    print(f"  Packets: {ipv6['packets']}")
    print(f"  Bytes:   {format_bytes(ipv6['bytes'])}")
    print("  Protocols:")
    for protocol, count in ipv6["protocols"]:
        print(f"    {protocol:10} {count}")
    print("  Top sources:")
    for ip, count in ipv6["sources"][:10]:
        print(f"    {ip:39} {count}")


def show_timeline():
    print("\nTRAFFIC TIMELINE")
    items = timeline.get_snapshot(15)
    if not items:
        print("  Нет данных")
        return

    print("  Time       Packets    Bytes     TCP UDP SYN RST DNS TLS HTTP")
    for item in items:
        stamp = time.strftime("%H:%M:%S", time.localtime(item["second"]))
        print(
            f"  {stamp}   {item['packets']:>7}  "
            f"{format_bytes(item['bytes']):>9}  "
            f"{item['tcp']:>3} {item['udp']:>3} "
            f"{item['syn']:>3} {item['rst']:>3} "
            f"{item['dns']:>3} {item['tls']:>3} {item['http']:>4}"
        )

    peaks = timeline.get_peaks(60)
    if peaks["packets"] is not None:
        stamp = time.strftime("%H:%M:%S", time.localtime(peaks["packets"]["second"]))
        print(f"  Peak packets: {stamp} / {peaks['packets']['packets']}")
    if peaks["bytes"] is not None:
        stamp = time.strftime("%H:%M:%S", time.localtime(peaks["bytes"]["second"]))
        print(f"  Peak bytes:   {stamp} / {format_bytes(peaks['bytes']['bytes'])}")
    if peaks["syn"] is not None and peaks["syn"]["syn"]:
        stamp = time.strftime("%H:%M:%S", time.localtime(peaks["syn"]["second"]))
        print(f"  Peak SYN:     {stamp} / {peaks['syn']['syn']}")


def show_live_flows(limit=10):
    all_flows = flow_engine.snapshot()
    flows = all_flows[:limit]

    print("\nFLOW ENGINE")
    print(f"  Observed flows: {len(all_flows)}")
    if not flows:
        print("  Нет потоков")
        return

    for flow in flows:
        print(
            f"  {flow['protocol']:7} "
            f"{flow['src_ip']}:{flow['src_port']} <-> "
            f"{flow['dst_ip']}:{flow['dst_port']} | "
            f"PKT {flow['packets']:<6} "
            f"BYTES {format_bytes(flow['bytes']):>10} "
            f"STATE {flow['state']:<13} "
            f"ID {flow['flow_id']}"
        )


def show_live_network_analytics():
    data = network_analytics.snapshot()
    print("\nADVANCED NETWORK ANALYTICS")
    print(f"  Window:                 {data['window_seconds']} sec")
    print(f"  Packets/sec:            {data['packets_per_sec']:.2f}")
    print(f"  Bytes/sec:              {format_speed(data['bytes_per_sec'])}/s")
    print(f"  Connection churn/min:   {data['connection_churn_per_minute']:.2f}")
    print(f"  Idle flows:             {data['idle_flow_count']}")
    print("  Entropy:")
    for name, value in data['entropy'].items():
        print(f"    {name:12}: {value:.3f}")
    burst = data['traffic_burst']
    print(
        f"  Burst ({burst['window_seconds']}s): "
        f"{burst['packets']} packets / {format_bytes(burst['bytes'])} "
        f"{'[OBSERVED BURST]' if burst['detected'] else ''}"
    )
    print("  Packet sizes:")
    for bucket, count in data['packet_size_distribution']:
        print(f"    {bucket:10}: {count}")
    print("  Direction:")
    for direction, count in data['direction_packets']:
        print(f"    {direction:8}: {count}")
    print("  Top flow rates:")
    for item in data['top_flow_rates'][:5]:
        print(
            f"    {item['flow_id']} "
            f"{format_speed(item['bytes_per_sec'])}/s "
            f"{item['packets_per_sec']:.1f} pkt/s"
        )


def show_live_behavioral():
    data = behavioral_intelligence.snapshot(limit=5)
    recent = behavioral_intelligence.anomalies(5)
    print("\nBEHAVIORAL INTELLIGENCE")
    print(f"  Hosts:    {len(data.get('host', []))}")
    print(f"  Processes: {len(data.get('process', []))}")
    print(f"  Servers:  {len(data.get('server', []))}")
    print(f"  Recent anomalies: {len(recent)}")
    for item in recent:
        print(f"  [{item['severity']}] {item['event_type']} | {item['evidence'][0] if item['evidence'] else '-'}")

def show_live_server_monitor():
    data = server_monitor.snapshot()
    print("\nSERVER MONITORING")
    if not data:
        print("  No explicit server profiles configured")
        return
    for item in data[:10]:
        p = item["profile"]; o = item["observed"]
        print(f"  {p['server_id']:18} {p['name'][:24]:24} flows={o['flows']:<6} packets={o['packets']:<8}")
        if o["clients"]:
            print(f"    clients: {o['clients'][:5]}")
        if o["ports"]:
            print(f"    ports:   {o['ports'][:5]}")

def show_live_soc_alerts():
    alerts = alert_manager.snapshot()
    incidents = incident_manager.snapshot()
    print("\nSOC ALERTS / INCIDENTS")
    print(f"  Alerts: {len(alerts)}  Incidents: {len(incidents)}")
    for alert in alerts[:5]:
        print(f"  [{alert['severity']}] risk={alert.get('risk_score', 0):3} {alert['status']} {alert['event_type']} x{alert['occurrences']}")


def show_live_tcp_connections(limit=10):
    # Снимаем только примитивные поля, которые реально используются ниже.
    # Это исключает утечку ссылок на вложенные mutable-структуры из state.
    with state.stats_lock:
        tcp_data_snapshot = []
        for connection, data in state.tcp_connections.items():
            tcp_data_snapshot.append((
                connection,
                {
                    "state": data.get("state", "UNKNOWN"),
                    "bytes": data.get("bytes", 0),
                    "packets": data.get("packets", 0),
                    "tx_bytes": data.get("tx_bytes", 0),
                    "rx_bytes": data.get("rx_bytes", 0),
                    "first_seen": data.get("first_seen"),
                    "last_seen": data.get("last_seen"),
                    "time_wait_until": data.get("time_wait_until"),
                    "handshake_complete": bool(data.get("handshake_complete", False)),
                    "syn_seen": bool(data.get("syn_seen", False)),
                    "rtt_samples_count": len(data.get("rtt_samples", ())),
                    "retransmissions": data.get("retransmissions", 0),
                    "duplicate_acks": data.get("duplicate_acks", 0),
                },
            ))
        current_local_ip = state.local_interface_ip
        cleanup_enabled = state.time_wait_cleanup

    now = time.time()
    state_data = Counter()

    for _, data in tcp_data_snapshot:
        tcp_state = data["state"]
        if tcp_state == "TIME_WAIT" and cleanup_enabled:
            time_wait_until = data.get("time_wait_until")
            if time_wait_until is None or now >= time_wait_until:
                continue
        state_data[tcp_state] += 1

    terminal_states = {"TIME_WAIT", "RESET"}
    active_connections = [
        (connection, data)
        for connection, data in tcp_data_snapshot
        if data["state"] not in terminal_states
    ]
    active_connections.sort(key=lambda item: item[1]["bytes"], reverse=True)

    print("\nACTIVE TCP CONNECTIONS:")
    if active_connections:
        for connection, data in active_connections[:limit]:
            first_endpoint = connection[0]
            second_endpoint = connection[1]

            if current_local_ip == first_endpoint[0]:
                local_endpoint = first_endpoint
                remote_endpoint = second_endpoint
            elif current_local_ip == second_endpoint[0]:
                local_endpoint = second_endpoint
                remote_endpoint = first_endpoint
            else:
                local_endpoint = first_endpoint
                remote_endpoint = second_endpoint

            duration = (
                data["last_seen"] - data["first_seen"]
                if data["first_seen"] is not None
                else 0
            )
            rate_text = format_speed(data["bytes"] / duration) + "/s" if duration >= 0.05 else "N/A"

            print(
                f"  {local_endpoint[0]}:{local_endpoint[1]} "
                f"<-> {remote_endpoint[0]}:{remote_endpoint[1]} "
                f"{data['state']:<13} PKT {data['packets']:<7} "
                f"BYTES {format_bytes(data['bytes']):>10} "
                f"TX {format_bytes(data['tx_bytes']):>9} "
                f"RX {format_bytes(data['rx_bytes']):>9} "
                f"RATE {rate_text:>10} {duration:>7.2f}s"
            )
            print(
                f"    HS {get_handshake_status(data)} "
                f"RTT {data['rtt_samples_count']} samples "
                f"RETRANS {data.get('retransmissions', 0)} "
                f"DUPACK {data.get('duplicate_acks', 0)}"
            )
    else:
        print("  Нет активных TCP соединений")

    print("\nTCP STATE SUMMARY:")
    if state_data:
        print(f"  TRACKED:      {len(tcp_data_snapshot)}")
        print(f"  ACTIVE:       {len(active_connections)}")
        print(f"  ESTABLISHED:  {state_data.get('ESTABLISHED', 0)}")
        print(f"  HANDSHAKE OK: {sum(1 for _, data in tcp_data_snapshot if get_handshake_status(data) == 'YES')}")
        print(f"  FIN_WAIT:     {sum(state_data.get(item, 0) for item in ('FIN_WAIT_1', 'FIN_WAIT_2'))}")
        print(f"  CLOSE_WAIT:   {state_data.get('CLOSE_WAIT', 0)}")
        print(f"  TIME_WAIT:    {state_data.get('TIME_WAIT', 0)}")
        print(f"  RESET:        {state_data.get('RESET', 0)}")
    else:
        print("  Нет TCP данных")


def _safe_show(label, function):
    try:
        function()
    except Exception as error:
        with state.stats_lock:
            state.analysis_errors[f"monitor:{label}"] += 1
            state.analysis_last_errors[f"monitor:{label}"] = str(error)
        print(f"\n[MONITOR] {label}: {error}")


def statistics_monitor():
    previous_time = time.time()
    previous_rx_bytes = 0
    previous_tx_bytes = 0
    previous_rx_packets = 0
    previous_tx_packets = 0

    while state.running:
        time.sleep(5)
        if not state.running:
            break

        current_time = time.time()

        with state.stats_lock:
            current_packet_count = state.packet_count
            current_total_bytes = state.total_bytes
            current_rx_bytes = state.rx_bytes
            current_tx_bytes = state.tx_bytes
            current_rx_packets = state.rx_packets
            current_tx_packets = state.tx_packets
            protocol_data = state.protocols.most_common()
            tcp_flag_data = state.tcp_flags.most_common()

        elapsed = max(1.0, current_time - previous_time)
        rx_speed = (current_rx_bytes - previous_rx_bytes) / elapsed
        tx_speed = (current_tx_bytes - previous_tx_bytes) / elapsed
        rx_packet_speed = (current_rx_packets - previous_rx_packets) / elapsed
        tx_packet_speed = (current_tx_packets - previous_tx_packets) / elapsed

        previous_time = current_time
        previous_rx_bytes = current_rx_bytes
        previous_tx_bytes = current_tx_bytes
        previous_rx_packets = current_rx_packets
        previous_tx_packets = current_tx_packets

        print("\n\n" + "-" * 70)
        print("LIVE STATISTICS")
        print("-" * 70)
        _safe_show("dashboard", dashboard.show_dashboard)
        print(f"Packets : {current_packet_count}")
        print(f"Bytes   : {current_total_bytes}")
        print(f"RX: {format_bytes(current_rx_bytes)} ({format_speed(rx_speed)}/s)")
        print(f"TX: {format_bytes(current_tx_bytes)} ({format_speed(tx_speed)}/s)")
        print(f"RX packets/s: {rx_packet_speed:.1f}")
        print(f"TX packets/s: {tx_packet_speed:.1f}")

        print("\nTCP Flags:")
        for flag, count in tcp_flag_data:
            print(f"  {flag:5}: {count}")

        print("\nProtocols:")
        for protocol, count in protocol_data:
            print(f"  {protocol}: {count}")

        _safe_show("security", show_live_security)
        _safe_show("top_talkers", show_live_top_talkers)
        _safe_show("applications", show_application_stats)
        _safe_show("tls", show_tls_stats)
        _safe_show("network_layers", show_network_layers)
        _safe_show("timeline", show_timeline)
        _safe_show("flows", show_live_flows)
        _safe_show("network_analytics", show_live_network_analytics)
        _safe_show("server_monitor", show_live_server_monitor)
        _safe_show("behavioral", show_live_behavioral)
        _safe_show("soc_alerts", show_live_soc_alerts)
        _safe_show("tcp_connections", show_live_tcp_connections)
        _safe_show("health", analyzer_health.show)
        _safe_show("filter", show_filter)

        print("\nControls:")
        print("  Ctrl+X — изменить фильтр")
        print("  Ctrl+T — TIME_WAIT cleanup ON/OFF")
        print("  Ctrl+P — PCAP ON/OFF")
        print("  Ctrl+S — сохранить TXT отчёт")
        print("  Ctrl+E — JSON + CSV экспорт")
        print("  Ctrl+D — SOC dashboard")
        print("  Ctrl+M — network map")
        print("  Ctrl+I — evidence pack")
        print("  Ctrl+C — остановить")
        print("-" * 70)


def show_statistics():
    print("\n")
    print("=" * 70)
    print("                    СТАТИСТИКА")
    print("=" * 70)

    with state.stats_lock:
        current_packet_count = state.packet_count
        current_total_bytes = state.total_bytes
        current_rx_packets = state.rx_packets
        current_rx_bytes = state.rx_bytes
        current_tx_packets = state.tx_packets
        current_tx_bytes = state.tx_bytes
        protocol_data = state.protocols.most_common()
        tcp_flag_data = state.tcp_flags.most_common()
        source_data = state.sources.most_common(10)
        destination_data = state.destinations.most_common(10)
        port_data = state.ports.most_common(10)
        tcp_connection_data = sorted(
            state.tcp_connections.items(),
            key=lambda item: item[1]["bytes"],
            reverse=True
        )[:10]
        tcp_total_packets = sum(data["packets"] for data in state.tcp_connections.values())
        tcp_data_segments = sum(data.get("data_segments", 0) for data in state.tcp_connections.values())
        tcp_total_bytes = sum(data["bytes"] for data in state.tcp_connections.values())
        tcp_state_data = Counter(data["state"] for data in state.tcp_connections.values())
        tcp_event_data = state.tcp_events.copy()
        tcp_handshakes = sum(1 for data in state.tcp_connections.values() if data.get("handshake_complete", False))
        tcp_handshake_partial = sum(1 for data in state.tcp_connections.values() if get_handshake_status(data) == "PARTIAL")
        tcp_handshake_missed = sum(1 for data in state.tcp_connections.values() if get_handshake_status(data) == "MISSED")
        tcp_active = sum(1 for data in state.tcp_connections.values() if get_tcp_close_reason(data) == "ACTIVE")
        tcp_fin_closes = sum(1 for data in state.tcp_connections.values() if get_tcp_close_reason(data) == "FIN")
        tcp_rst_closes = sum(1 for data in state.tcp_connections.values() if get_tcp_close_reason(data) == "RST")
        tcp_retransmissions = sum(data.get("retransmissions", 0) for data in state.tcp_connections.values())
        tcp_duplicate_acks = sum(data.get("duplicate_acks", 0) for data in state.tcp_connections.values())
        tcp_fast_retransmit_candidates = sum(data.get("fast_retransmit_candidates", 0) for data in state.tcp_connections.values())
        tcp_rtt_values = [sample for data in state.tcp_connections.values() for sample in data.get("rtt_samples", [])]
        tcp_rtt_outliers = sum(data.get("rtt_outliers", 0) for data in state.tcp_connections.values())
        flow_count = len(state.flows)

    flow_data = flow_engine.snapshot(limit=10)

    print(f"Всего пакетов: {current_packet_count}")
    print(f"Всего байт:    {current_total_bytes}")

    print("\nТрафик:")
    print(f"  RX: {format_bytes(current_rx_bytes)} ({current_rx_packets} пакетов)")
    print(f"  TX: {format_bytes(current_tx_bytes)} ({current_tx_packets} пакетов)")

    print("\nTCP Flags:")
    for flag, count in tcp_flag_data:
        print(f"  {flag:5}: {count}")

    print("\nПротоколы:")
    for protocol, count in protocol_data:
        print(f"  {protocol:10} {count}")

    print("\nTop источников:")
    for ip, count in source_data:
        print(f"  {ip:39} {count}")

    print("\nTop назначений:")
    for ip, count in destination_data:
        print(f"  {ip:39} {count}")

    print("\nTop портов:")
    for port, count in port_data:
        print(f"  {port:10} {count}")

    print("\nFLOW ENGINE")
    print(f"  Active/observed flows: {flow_count}")
    if flow_data:
        for flow in flow_data:
            endpoint_left = f"{flow['src_ip']}:{flow['src_port']}"
            endpoint_right = f"{flow['dst_ip']}:{flow['dst_port']}"
            print(
                f"  {flow['protocol']:7} {endpoint_left} <-> {endpoint_right} | "
                f"{flow['packets']} pkts | {format_bytes(flow['bytes'])} | "
                f"state={flow['state']} | id={flow['flow_id']}"
            )
    else:
        print("  Нет потоков")

    print("\nTCP ANALYSIS")
    print(f"Tracked connections: {len(tcp_connection_data)} shown / {len(state.tcp_connections)} total")
    print("\nTCP EVENTS")
    print(f"  SYN:          {tcp_event_data.get('SYN', 0)}")
    print(f"  SYN-ACK:      {tcp_event_data.get('SYN-ACK', 0)}")
    print(f"  FIN:          {tcp_event_data.get('FIN', 0)}")
    print(f"  RST:          {tcp_event_data.get('RST', 0)}")
    print(f"  COMPLETED:    {tcp_handshakes}")

    print("\nTCP HEALTH")
    print(f"  Tracked:              {len(state.tcp_connections)}")
    print(f"  Handshake completed:  {tcp_handshakes}")
    print(f"  Handshake partial:    {tcp_handshake_partial}")
    print(f"  Handshake missed:     {tcp_handshake_missed}")
    print(f"  Reset:                {tcp_state_data.get('RESET', 0)}")
    print(f"  Closed normally:      {tcp_state_data.get('TIME_WAIT', 0)}")

    print("\nTCP LIFECYCLE")
    print(f"  Active:               {tcp_active}")
    print(f"  Closed by FIN:        {tcp_fin_closes}")
    print(f"  Closed by RST:        {tcp_rst_closes}")

    print("\nTCP STATES:")
    for tcp_state, count in tcp_state_data.most_common():
        print(f"  {tcp_state:15} {count}")

    print("\nTCP RELIABILITY")
    print(f"  Data segments:               {tcp_data_segments}")
    print(f"  Retransmissions:             {tcp_retransmissions}")
    retransmission_rate = tcp_retransmissions / tcp_data_segments * 100 if tcp_data_segments else 0
    print(f"  Retransmission rate:         {retransmission_rate:.2f}%")
    print(f"  Duplicate ACK:               {tcp_duplicate_acks}")
    print(f"  Fast retransmit candidates:  {tcp_fast_retransmit_candidates}")

    print("\nTCP LATENCY")
    print(f"  RTT samples:                 {len(tcp_rtt_values)}")
    print(f"  RTT outliers (>3 s):         {tcp_rtt_outliers}")
    if tcp_rtt_values:
        print(f"  RTT min:                     {min(tcp_rtt_values) * 1000:.2f} ms")
        print(f"  RTT avg:                     {sum(tcp_rtt_values) / len(tcp_rtt_values) * 1000:.2f} ms")
        print(f"  RTT max:                     {max(tcp_rtt_values) * 1000:.2f} ms")
    else:
        print("  RTT min:                     N/A")
        print("  RTT avg:                     N/A")
        print("  RTT max:                     N/A")

    print("\nTCP TRAFFIC")
    print(f"  Total TCP packets: {tcp_total_packets}")
    print(f"  Total TCP bytes:   {format_bytes(tcp_total_bytes)}")

    print("\nTCP CONNECTIONS:")
    if tcp_connection_data:
        for connection, data in tcp_connection_data:
            left, right = connection[0], connection[1]
            duration = data["last_seen"] - data["first_seen"] if data["first_seen"] is not None else 0
            print(f"  {left[0]}:{left[1]} <-> {right[0]}:{right[1]}")
            print(f"    State:       {data['state']}")
            print(f"    Packets:     {data['packets']}")
            print(f"    Bytes:       {format_bytes(data['bytes'])}")
            print(f"    Duration:    {duration:.2f} s")
            print(f"    Rate:        {format_speed(data['bytes'] / duration)}/s" if duration >= 0.05 else "    Rate:        N/A")
            print(f"    Handshake:   {get_handshake_status(data)}")
            print(f"    Lifecycle:   {get_tcp_close_reason(data)}")
            print(f"    TX:          {data['tx_packets']} / {format_bytes(data['tx_bytes'])}")
            print(f"    RX:          {data['rx_packets']} / {format_bytes(data['rx_bytes'])}")
            print(f"    Retransmits: {data.get('retransmissions', 0)}")
            print(f"    Duplicate ACK: {data.get('duplicate_acks', 0)}")
            print(f"    RTT samples: {len(data.get('rtt_samples', []))}")
    else:
        print("  Нет TCP соединений")

    show_live_security()
    show_live_top_talkers(limit=10)
    show_application_stats()
    show_tls_stats()
    show_network_layers()
    show_timeline()

    print("\nSECURITY MODE")
    print(f"  Capture mode: {state.capture_mode}")
    if state.replay_path:
        print(f"  Replay PCAP:  {state.replay_path}")

    print("=" * 70)
