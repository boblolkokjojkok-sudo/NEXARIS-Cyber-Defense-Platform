from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP
from scapy.layers.inet6 import _ICMPv6 as ICMPv6
from datetime import datetime
import time
import state
import baseline
import timeline
import security_analyzer
import pcap_writer
import arp_analyzer
import ipv6_analyzer
import application_analyzer
import flow_engine
tls_analyzer = __import__("tls_analyzer")
import quic_analyzer
import network_analytics
import process_intelligence
import host_intelligence
import performance_monitor
import behavioral_intelligence
import feature_pipeline
import detection_rules
import packet_store
from security import detection_pipeline

from filters import packet_matches_filter
from tcp_analyzer import (
    get_connection_key,
    get_tcp_flags,
    get_tcp_connection_state,
    analyze_tcp_reliability,
)


def _ip_layer(packet):
    if IP in packet:
        return packet[IP]
    if IPv6 in packet:
        return packet[IPv6]
    return None


def _direction(ip):
    if ip is None:
        return "OTHER"

    if state.local_interface_ip is not None and ip.src == state.local_interface_ip:
        return "TX"

    if state.local_interface_ip is not None and ip.dst == state.local_interface_ip:
        return "RX"

    if state.local_interface_ipv6 is not None and ip.src == state.local_interface_ipv6:
        return "TX"

    if state.local_interface_ipv6 is not None and ip.dst == state.local_interface_ipv6:
        return "RX"

    return "OTHER"


def _update_common_stats(ip, packet_size, direction):
    with state.stats_lock:
        state.packet_count += 1
        state.total_bytes += packet_size
        state.sources[ip.src] += 1
        state.destinations[ip.dst] += 1

        if direction == "TX":
            state.tx_packets += 1
            state.tx_bytes += packet_size
        elif direction == "RX":
            state.rx_packets += 1
            state.rx_bytes += packet_size


def _update_tcp_stats(packet, ip, packet_size, direction):
    tcp = packet[TCP]
    connection_key = get_connection_key(packet, "TCP")

    with state.stats_lock:
        state.ports[int(tcp.sport)] += 1
        state.ports[int(tcp.dport)] += 1

        flag_text = get_tcp_flags(packet)
        for flag in flag_text.split(","):
            state.tcp_flags[flag] += 1

        flags = int(tcp.flags)
        if flags & 0x02:
            state.tcp_events["SYN"] += 1
        if (flags & 0x02) and (flags & 0x10):
            state.tcp_events["SYN-ACK"] += 1
        if flags & 0x01:
            state.tcp_events["FIN"] += 1
        if flags & 0x04:
            state.tcp_events["RST"] += 1

    if connection_key is None:
        return connection_key

    with state.stats_lock:
        state.connections[connection_key]["packets"] += 1
        state.connections[connection_key]["bytes"] += packet_size
        state.connections[connection_key]["protocol"] = "TCP"

        tcp_data = state.tcp_connections[connection_key]
        tcp_data["packets"] += 1
        tcp_data["bytes"] += packet_size

        now = time.time()
        if tcp_data["first_seen"] is None:
            tcp_data["first_seen"] = now
        tcp_data["last_seen"] = now

        if direction == "TX":
            tcp_data["tx_packets"] += 1
            tcp_data["tx_bytes"] += packet_size
        elif direction == "RX":
            tcp_data["rx_packets"] += 1
            tcp_data["rx_bytes"] += packet_size
        else:
            tcp_data["other_packets"] += 1
            tcp_data["other_bytes"] += packet_size

        analyze_tcp_reliability(packet, tcp_data, direction)

        previous_state = tcp_data["state"]

        if int(tcp.flags) & 0x04:
            tcp_data["close_reason"] = "RST"
        elif int(tcp.flags) & 0x01:
            tcp_data["close_reason"] = "FIN"

        tcp_data["state"] = get_tcp_connection_state(
            packet,
            tcp_data
        )

        full_handshake = (
            tcp_data["syn_seen"]
            and tcp_data["syn_ack_seen"]
            and tcp_data["state"] == "ESTABLISHED"
        )
        tcp_data["handshake_complete"] = full_handshake or tcp_data.get("handshake_complete", False)
        if full_handshake:
            tcp_data["handshake_status"] = "COMPLETE"
        elif tcp_data.get("handshake_complete") and tcp_data.get("handshake_status") is None:
            tcp_data["handshake_status"] = "PARTIAL"

        if (
            tcp_data["state"] == "TIME_WAIT"
            and previous_state != "TIME_WAIT"
        ):
            tcp_data["time_wait_until"] = (
                time.time() + state.TIME_WAIT_TIMEOUT
            )

    return connection_key


def _update_udp_stats(packet, ip, packet_size):
    udp = packet[UDP]
    connection_key = get_connection_key(packet, "UDP")

    with state.stats_lock:
        state.ports[int(udp.sport)] += 1
        state.ports[int(udp.dport)] += 1

        if connection_key is not None:
            state.connections[connection_key]["packets"] += 1
            state.connections[connection_key]["bytes"] += packet_size
            state.connections[connection_key]["protocol"] = "UDP"


def _update_protocol(protocol):
    with state.stats_lock:
        state.protocols[protocol] += 1


def _run_stage(name, function, packet):
    started = time.perf_counter()
    try:
        function(packet)
        performance_monitor.stage(name, time.perf_counter() - started)
    except Exception as error:
        performance_monitor.stage(name, time.perf_counter() - started, error=True)
        with state.stats_lock:
            state.analysis_errors[name] += 1
            state.analysis_last_errors[name] = str(error)


def _analyze_packet(packet, from_pipeline=False):
    # baseline и security до фильтра
    _run_stage("baseline", baseline.record_packet, packet)
    _run_stage("timeline", timeline.record_packet, packet)
    _run_stage("arp", arp_analyzer.analyze_packet, packet)
    _run_stage("ipv6", ipv6_analyzer.analyze_packet, packet)
    _run_stage("application", application_analyzer.analyze_packet, packet)
    _run_stage("tls", tls_analyzer.analyze_packet, packet)
    _run_stage("quic", quic_analyzer.analyze_packet, packet)
    _run_stage("security", security_analyzer.analyze_packet, packet)
    _run_stage("pcap", pcap_writer.write, packet)

    # Flow Engine анализирует весь захват до display-фильтра.
    packet_size = len(packet)
    ip = _ip_layer(packet)
    direction = _direction(ip)
    flow_key = None
    try:
        flow_key = flow_engine.record_packet(
            packet,
            direction=direction,
            packet_size=packet_size,
        )
        if flow_key is not None:
            flow_snapshot = flow_engine.get_flow(flow_key)
            network_analytics.record_flow(flow_snapshot)
    except Exception as error:
        with state.stats_lock:
            state.analysis_errors["flow"] += 1
            state.analysis_last_errors["flow"] = str(error)

    _run_stage(
        "network_analytics",
        lambda current_packet: network_analytics.record_packet(
            current_packet,
            direction=direction,
            packet_size=packet_size,
        ),
        packet,
    )

    # Display filter is intentionally applied only after all analysis stages.
    # Capture statistics, flows, baseline and security telemetry are therefore
    # not destroyed by a display filter.

    # Bounded live evidence buffer used by the desktop Packet Inspector.
    # It stores parsed headers by default and raw bytes only when privacy.store_payload is enabled.
    packet_inspector_id = None
    try:
        packet_inspector_id = packet_store.record(packet, direction=direction, flow_key=flow_key)
    except Exception as error:
        with state.stats_lock:
            state.analysis_errors["packet_store"] += 1
            state.analysis_last_errors["packet_store"] = str(error)

    if ARP in packet:
        arp = packet[ARP]
        if not from_pipeline:
            _update_protocol("ARP")
        with state.stats_lock:
            if not from_pipeline:
                state.packet_count += 1
                state.total_bytes += packet_size
        if state.suppress_packet_print:
            return
        current_time = datetime.now().strftime("%H:%M:%S")
        print(
            f"[{current_time}] ARP | {getattr(arp, 'psrc', '-') } -> "
            f"{getattr(arp, 'pdst', '-')} | op={int(getattr(arp, 'op', 0))} | "
            f"{packet_size:5} bytes"
        )
        return

    if ip is None:
        return

    if not from_pipeline:
        _update_common_stats(ip, packet_size, direction)

    # Host traffic counters are packet-based; flow counts are updated separately
    # when a flow is first observed.
    try:
        host_protocol = "TCP" if TCP in packet else "UDP" if UDP in packet else "ICMP" if ICMP in packet else "ICMPv6" if ICMPv6 in packet else "OTHER"
        src_host_port = int(packet[TCP].sport) if TCP in packet else int(packet[UDP].sport) if UDP in packet else None
        dst_host_port = int(packet[TCP].dport) if TCP in packet else int(packet[UDP].dport) if UDP in packet else None
        host_intelligence.observe_packet(ip.src, ip.dst, host_protocol, src_host_port, packet_size)
        host_intelligence.observe_packet(ip.dst, ip.src, host_protocol, dst_host_port, packet_size)
    except Exception as error:
        with state.stats_lock:
            state.analysis_errors["host_intelligence"] += 1
            state.analysis_last_errors["host_intelligence"] = str(error)

    protocol = "OTHER"
    src_port = "-"
    dst_port = "-"

    tcp_data = None

    if TCP in packet:
        protocol = "TCP"
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
        connection_key = _update_tcp_stats(packet, ip, packet_size, direction)
        if connection_key is not None:
            with state.stats_lock:
                tcp_data = state.tcp_connections.get(connection_key)
            flow_key = flow_engine.make_flow_key(
                ip.src, packet[TCP].sport, ip.dst, packet[TCP].dport, "TCP"
            )
            _run_stage(
                "flow_tcp_metadata",
                lambda _: flow_engine.update_tcp_metadata(flow_key, tcp_data),
                packet,
            )

    elif UDP in packet:
        protocol = "UDP"
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)
        _update_udp_stats(packet, ip, packet_size)

    elif ICMP in packet:
        protocol = "ICMP"
        if not from_pipeline:
            _update_protocol(protocol)

    elif ICMPv6 in packet:
        protocol = "ICMPv6"
        if not from_pipeline:
            _update_protocol(protocol)

    else:
        if IPv6 not in packet and not from_pipeline:
            _update_protocol(protocol)

    if protocol in ("TCP", "UDP") and not from_pipeline:
        _update_protocol(protocol)

    # Server/process correlation is performed on newly observed flows only.
    if protocol in ("TCP", "UDP"):
        try:
            current_key = flow_engine.make_flow_key(
                ip.src, src_port if src_port != "-" else 0,
                ip.dst, dst_port if dst_port != "-" else 0, protocol
            )
            flow_snapshot = flow_engine.get_flow(current_key)
            if flow_snapshot and flow_snapshot.get("packets") == 1:
                import server_monitor, process_monitor, detection_rules
                process_info = None
                if state.local_interface_ip in (ip.src, ip.dst) or state.local_interface_ipv6 in (ip.src, ip.dst):
                    local_ip = ip.src if ip.src in (state.local_interface_ip, state.local_interface_ipv6) else ip.dst
                    local_port = src_port if local_ip == ip.src else dst_port
                    remote_ip = ip.dst if local_ip == ip.src else ip.src
                    remote_port = dst_port if local_ip == ip.src else src_port
                    if local_port != "-" and remote_port != "-":
                        process_info = process_monitor.correlate(local_ip, local_port, remote_ip, remote_port, protocol)
                        if process_info and process_info.get("status") == "MATCHED":
                            process_info = dict(process_info)
                            process_info["process_id"] = process_intelligence.process_id_from_info(process_info)
                        flow_engine.update_metadata(current_key, process_info)
                flow_snapshot = flow_engine.get_flow(current_key) or flow_snapshot
                host_intelligence.observe_flow(flow_snapshot)
                process_intelligence.observe_flow(flow_snapshot, process_info)
                server_ids = server_monitor.observe_flow(flow_snapshot)
                process_name = process_info.get("process_name") if process_info and process_info.get("status") == "MATCHED" else None
                detection_rules.inspect_flow(server_ids, flow_snapshot, process_name)
                feature_pipeline.record(flow_snapshot)
                detection_pipeline.evaluate(flow_snapshot, new_flow=True)
        except Exception as error:
            state.analysis_errors["server_process_flow"] += 1
            state.analysis_last_errors["server_process_flow"] = str(error)

    if protocol in ("TCP", "UDP"):
        try:
            current_key = flow_engine.make_flow_key(
                ip.src, src_port if src_port != "-" else 0,
                ip.dst, dst_port if dst_port != "-" else 0, protocol
            )
            current_flow = flow_engine.get_flow(current_key)
            detection_pipeline.evaluate(
                current_flow,
                new_flow=bool(current_flow and current_flow.get("packets") == 1),
            )
            process_intelligence.observe_packet(current_flow, packet_size, direction)
            behavioral_intelligence.inspect_packet(
                current_flow,
                packet_size,
                is_new_flow=bool(current_flow and current_flow.get("packets") == 1),
            )
        except Exception as error:
            with state.stats_lock:
                state.analysis_errors["process_intelligence"] += 1
                state.analysis_last_errors["process_intelligence"] = str(error)

    if not packet_matches_filter(packet):
        return

    if state.suppress_packet_print:
        return

    current_time = datetime.now().strftime("%H:%M:%S")
    flag_text = get_tcp_flags(packet) if TCP in packet else "-"
    print(
        f"[{current_time}] "
        f"{ip.src:39} -> {ip.dst:39} | "
        f"{protocol:6} | "
        f"{str(src_port):5} -> {str(dst_port):5} | "
        f"{packet_size:5} bytes | {flag_text}"
    )


# Public entry point keeps capture.py API stable while collecting performance telemetry.
def analyze_packet(packet, from_pipeline=False):
    started = performance_monitor.packet_started()
    try:
        _analyze_packet(packet, from_pipeline=from_pipeline)
    except Exception:
        performance_monitor.packet_finished(started, error=True)
        raise
    else:
        performance_monitor.packet_finished(started)
