# прочек протоколов приложений

from collections import Counter

from scapy.all import IP, IPv6, TCP, UDP

try:
    from scapy.layers.dhcp import BOOTP, DHCP
except Exception:
    BOOTP = None
    DHCP = None

try:
    from scapy.packet import Raw
except Exception:
    Raw = None

import state


PORT_PROTOCOLS = {
    20: "FTP",
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    465: "SMTPS",
    587: "SMTP",
    993: "IMAPS",
    995: "POP3S",
}


def _ip_layer(packet):
    if IP in packet:
        return packet[IP]
    if IPv6 in packet:
        return packet[IPv6]
    return None


def _payload_text(packet):
    if Raw is None or Raw not in packet:
        return ""
    try:
        return bytes(packet[Raw].load[:512]).decode("latin-1", errors="ignore")
    except Exception:
        return ""


def _guess_from_payload(text):
    if not text:
        return None

    first = text.split("\r\n", 1)[0]
    if first.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "HTTP/1.")):
        return "HTTP"

    if text.startswith("SSH-"):
        return "SSH"

    if first.startswith(("220 ", "220-")):
        return "FTP/SMTP"

    if first.startswith("* OK"):
        return "IMAP"

    return None


def _dhcp_type(packet):
    if DHCP is None or DHCP not in packet:
        return None

    try:
        for option in packet[DHCP].options:
            if isinstance(option, tuple) and option and option[0] == "message-type":
                value = option[1]
                names = {
                    1: "DISCOVER",
                    2: "OFFER",
                    3: "REQUEST",
                    4: "DECLINE",
                    5: "ACK",
                    6: "NAK",
                    7: "RELEASE",
                    8: "INFORM",
                }
                return names.get(value, str(value))
    except Exception:
        return None

    return None


def _record(protocol, packet, src, dst):
    size = len(packet)
    with state.security_lock:
        state.application_packets[protocol] += 1
        state.application_bytes[protocol] += size
        state.application_flows[(src, dst, protocol)] += 1


def analyze_packet(packet):
    ip = _ip_layer(packet)
    if ip is None:
        return

    src = ip.src
    dst = ip.dst

    if BOOTP is not None and DHCP is not None and DHCP in packet:
        protocol = "DHCP"
        message_type = _dhcp_type(packet)
        _record(protocol, packet, src, dst)
        if message_type:
            with state.security_lock:
                state.application_dhcp_types[message_type] += 1
        return

    protocol = None

    if TCP in packet:
        tcp = packet[TCP]
        sport = int(tcp.sport)
        dport = int(tcp.dport)
        protocol = PORT_PROTOCOLS.get(dport) or PORT_PROTOCOLS.get(sport)

        payload_protocol = _guess_from_payload(_payload_text(packet))
        if payload_protocol and protocol is None:
            protocol = payload_protocol
        elif payload_protocol == "FTP/SMTP" and protocol in (None, "FTP"):
            protocol = payload_protocol

    elif UDP in packet:
        udp = packet[UDP]
        sport = int(udp.sport)
        dport = int(udp.dport)
        protocol = PORT_PROTOCOLS.get(dport) or PORT_PROTOCOLS.get(sport)

    if protocol is None:
        return

    _record(protocol, packet, src, dst)


def get_snapshot():
    with state.security_lock:
        return {
            "packets": state.application_packets.most_common(),
            "bytes": state.application_bytes.most_common(),
            "flows": state.application_flows.most_common(20),
            "dhcp_types": state.application_dhcp_types.most_common(),
        }


def reset():
    return None
