# прочек IPv6

from scapy.all import IPv6, TCP, UDP
from scapy.layers.inet6 import _ICMPv6 as ICMPv6, ICMPv6EchoRequest, ICMPv6EchoReply

import state


def analyze_packet(packet):
    if IPv6 not in packet:
        return

    ip = packet[IPv6]

    if TCP in packet:
        protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMPv6 in packet:
        protocol = "ICMPv6"
    else:
        protocol = "OTHER"

    with state.security_lock:
        state.ipv6_packets += 1
        state.ipv6_bytes += len(packet)
        state.ipv6_sources[ip.src] += 1
        state.ipv6_destinations[ip.dst] += 1
        state.ipv6_protocols[protocol] += 1

        if ICMPv6 in packet:
            icmp = packet[ICMPv6]
            raw_type = getattr(icmp, "type", None)
            try:
                icmp_type = int(raw_type) if raw_type is not None else None
            except (TypeError, ValueError):
                icmp_type = None
            if icmp_type is not None and icmp_type >= 0:
                state.ipv6_icmp_types[icmp_type] += 1


def get_snapshot():
    with state.security_lock:
        return {
            "packets": state.ipv6_packets,
            "bytes": state.ipv6_bytes,
            "sources": state.ipv6_sources.most_common(10),
            "destinations": state.ipv6_destinations.most_common(10),
            "protocols": state.ipv6_protocols.most_common(),
            "icmp_types": state.ipv6_icmp_types.most_common(),
        }


def reset():
    return None
