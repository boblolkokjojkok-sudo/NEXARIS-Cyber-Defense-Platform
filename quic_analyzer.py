"""Passive QUIC/HTTP3 metadata detection for UDP traffic, without decryption."""
from scapy.all import UDP
import state

def analyze_packet(packet):
    if UDP not in packet: return None
    udp=packet[UDP]
    if int(udp.sport)!=443 and int(udp.dport)!=443: return None
    payload=bytes(getattr(udp,"payload",b""))
    if not payload: return None
    first=payload[0]; long_header=bool(first & 0x80); version=None; packet_type=None; dcid_len=None; scid_len=None
    if long_header and len(payload)>=6:
        version=f"0x{int.from_bytes(payload[1:5],'big'):08x}"; packet_type=(first>>4)&0x03
        dcid_len=payload[5]
        pos=6+dcid_len
        if pos < len(payload): scid_len=payload[pos]
    result={"identification":"POSSIBLE QUIC","http3":"POSSIBLE HTTP/3 OVER QUIC","long_header":long_header,"version":version,"packet_type":packet_type,"dcid_length":dcid_len,"scid_length":scid_len}
    with state.security_lock:
        state.quic_packets += 1
        if long_header: state.quic_long_headers += 1
        if version: state.quic_versions[version] += 1
    return result

def snapshot():
    with state.security_lock:
        return {"packets":state.quic_packets,"long_headers":state.quic_long_headers,"versions":state.quic_versions.most_common()}
