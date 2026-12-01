# консольная панель

import state
import baseline
import timeline
import security_analyzer
import tls_analyzer
import arp_analyzer
import ipv6_analyzer
import application_analyzer


def _format_bytes(value):
    value = float(value)
    units = ["B", "KB", "MB", "GB"]
    for unit in units:
        if value < 1024:
            return f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} TB"


def show_dashboard():
    security = security_analyzer.get_security_snapshot()
    base = baseline.get_baseline()
    rates = timeline.get_current_rates(10)
    history = timeline.get_snapshot(30)
    tls = tls_analyzer.get_snapshot()
    arp = arp_analyzer.get_snapshot()
    ipv6 = ipv6_analyzer.get_snapshot()
    apps = application_analyzer.get_snapshot()

    with state.security_lock:
        event_counts = state.security_event_counts.copy()
        recent = sorted(
            list(state.security_events),
            key=lambda event: getattr(event, "created_at", 0.0),
            reverse=True
        )[:3]

    packet_values = [item["packets"] for item in history]
    spark = timeline.sparkline(packet_values, 36)

    print("\n+----------------------------------------------------------+")
    print("|              NETWORK SECURITY MONITOR                   |")
    print("+----------------------------------------------------------+")
    print(
        f"| Packets/sec {rates['packets_per_sec']:>8.2f}   "
        f"Bytes/sec {_format_bytes(rates['bytes_per_sec']):>12} |"
    )
    print(
        f"| SYN/sec     {security['syn_per_sec']:>8.2f}   "
        f"RST/sec {security['rst_per_sec']:>10.2f}       |"
    )
    print(
        f"| SYN success {security['syn_success_ratio']:>7.1f}%   "
        f"Incomplete {security['incomplete_handshakes']:>8}       |"
    )
    print(
        f"| TCP flows   {security['tcp_connections']:>8}   "
        f"Hosts {security['unique_hosts']:>10}       |"
    )
    print(
        f"| IPv6        {ipv6['packets']:>8}   "
        f"ARP {arp['packets']:>13}          |"
    )
    print(
        f"| TLS ClientH  {tls['client_hellos']:>7}   "
        f"Pairs {tls['completed_handshakes']:>10}       |"
    )
    print("+----------------------------------------------------------+")
    print(
        f"| Events H {event_counts.get('HIGH', 0):>3} "
        f"M {event_counts.get('MEDIUM', 0):>3} "
        f"L {event_counts.get('LOW', 0):>3}"
        f"  Baseline {_format_bytes(base['bytes_per_sec'])}/s       |"
    )
    print("+----------------------------------------------------------+")
    peaks = timeline.get_peaks(60)
    peak_packets = peaks["packets"]["packets"] if peaks["packets"] else 0
    print(f"| Traffic timeline: {spark:<36}|")
    print(f"| Peak packets: {peak_packets:>5}   TLS negotiated: {sum(count for _, count in tls['negotiated_versions']):>5}       |")

    with state.stats_lock:
        error_count = sum(state.analysis_errors.values())
        last_errors = list(state.analysis_last_errors.items())[-2:]

    if error_count:
        print(f"| Analyzer errors: {error_count:<38}|")
        for name, message in last_errors:
            text = f"{name}: {message}"
            print(f"| {text[:56]:<56}|")

    print("| Recent events:                                           |")
    if recent:
        for event in recent:
            text = f"[{event.severity}] {event.event_type}"
            if getattr(event, "occurrences", 1) > 1:
                text += f" x{event.occurrences}"
            print(f"| {text[:56]:<56}|")
    else:
        print("| none                                                   |")

    top_apps = ", ".join(
        f"{name}:{count}"
        for name, count in apps["packets"][:5]
    ) or "none"
    top_sni = ", ".join(name for name, _ in tls["sni"][:4]) or "none"

    print(f"| Apps: {top_apps[:49]:<49}|")
    print(f"| SNI:  {top_sni[:49]:<49}|")
    print("+----------------------------------------------------------+")
