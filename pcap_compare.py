"""Offline PCAP metadata comparison. Payloads are never retained."""
from collections import Counter
from pathlib import Path


def summarize(path):
    try:
        from scapy.utils import PcapReader
    except Exception as exc:
        raise RuntimeError("Scapy is required for PCAP comparison") from exc
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(p)
    packets = 0; total_bytes = 0; protocols = Counter(); endpoints = Counter(); ports = Counter()
    reader = PcapReader(str(p))
    try:
        for pkt in reader:
            packets += 1; total_bytes += len(pkt)
            if pkt.haslayer("TCP"):
                proto = "TCP"; ports[int(pkt["TCP"].sport)] += 1; ports[int(pkt["TCP"].dport)] += 1
            elif pkt.haslayer("UDP"):
                proto = "UDP"; ports[int(pkt["UDP"].sport)] += 1; ports[int(pkt["UDP"].dport)] += 1
            elif pkt.haslayer("ICMP"):
                proto = "ICMP"
            elif pkt.haslayer("IPv6"):
                proto = "IPv6"
            elif pkt.haslayer("IP"):
                proto = "IP"
            else:
                proto = "OTHER"
            protocols[proto] += 1
            for layer in ("IP", "IPv6"):
                if pkt.haslayer(layer):
                    endpoints[pkt[layer].src] += 1; endpoints[pkt[layer].dst] += 1; break
    finally:
        reader.close()
    return {"path": str(p.resolve()), "packets": packets, "bytes": total_bytes, "protocols": dict(protocols), "top_endpoints": endpoints.most_common(20), "top_ports": ports.most_common(20)}


def compare(path_a, path_b):
    a, b = summarize(path_a), summarize(path_b)
    return {"available": True, "a": a, "b": b, "packet_delta": b["packets"] - a["packets"], "byte_delta": b["bytes"] - a["bytes"], "protocol_delta": {k: b["protocols"].get(k, 0) - a["protocols"].get(k, 0) for k in sorted(set(a["protocols"]) | set(b["protocols"]))}}
