"""Bounded live packet evidence buffer for the NEXARIS desktop inspector.

The store keeps packet metadata and parsed header fields by default. Raw bytes are
only retained when privacy.store_payload is enabled. This prevents the UI from
becoming an unbounded packet archive while still allowing live investigation.
"""
from __future__ import annotations

from collections import deque
from datetime import datetime
import threading
import time

from scapy.all import ARP, Ether, IP, IPv6, TCP, UDP, ICMP

import config_manager

_LOCK = threading.RLock()
_MAX_PACKETS = 2500
_MAX_RAW_BYTES = 4096
_BUFFER = deque(maxlen=_MAX_PACKETS)
_NEXT_ID = 0
_TOTAL_CAPTURED = 0
_TOTAL_DROPPED = 0
_PRIVACY_STORE_PAYLOAD = False
_PRIVACY_CACHE_AT = 0.0
_PRIVACY_CACHE_TTL = 5.0


def reset():
    global _NEXT_ID, _TOTAL_CAPTURED, _TOTAL_DROPPED
    with _LOCK:
        _BUFFER.clear()
        _NEXT_ID = 0
        _TOTAL_CAPTURED = 0
        _TOTAL_DROPPED = 0


def _privacy_store_payload() -> bool:
    global _PRIVACY_STORE_PAYLOAD, _PRIVACY_CACHE_AT
    now = time.monotonic()
    if now - _PRIVACY_CACHE_AT < _PRIVACY_CACHE_TTL:
        return _PRIVACY_STORE_PAYLOAD
    try:
        cfg = config_manager.load_config().get("privacy", {})
        _PRIVACY_STORE_PAYLOAD = bool(cfg.get("store_payload", False))
    except Exception:
        _PRIVACY_STORE_PAYLOAD = False
    _PRIVACY_CACHE_AT = now
    return _PRIVACY_STORE_PAYLOAD


def _layer_names(packet):
    names = []
    layer = packet
    while layer is not None:
        name = getattr(layer, "name", None) or layer.__class__.__name__
        names.append(str(name))
        try:
            layer = layer.payload
            if layer is None or layer.__class__.__name__ == "NoPayload":
                break
        except Exception:
            break
    return names


def _headers(packet):
    result = {}
    if Ether in packet:
        e = packet[Ether]
        result["ethernet"] = {
            "src": getattr(e, "src", None),
            "dst": getattr(e, "dst", None),
            "type": int(e.type) if getattr(e, "type", None) is not None else None,
        }
    if ARP in packet:
        a = packet[ARP]
        result["arp"] = {
            "op": int(getattr(a, "op", 0) or 0),
            "src_ip": getattr(a, "psrc", None),
            "dst_ip": getattr(a, "pdst", None),
            "src_mac": getattr(a, "hwsrc", None),
            "dst_mac": getattr(a, "hwdst", None),
        }
    ip = packet[IP] if IP in packet else packet[IPv6] if IPv6 in packet else None
    if ip is not None:
        result["ip"] = {
            "version": 4 if IP in packet else 6,
            "src": getattr(ip, "src", None),
            "dst": getattr(ip, "dst", None),
            "ttl": getattr(ip, "ttl", None) if IP in packet else None,
            "hop_limit": getattr(ip, "hlim", None) if IPv6 in packet else None,
            "proto": getattr(ip, "proto", None) if IP in packet else getattr(ip, "nh", None),
            "length": getattr(ip, "len", None),
        }
    if TCP in packet:
        t = packet[TCP]
        result["tcp"] = {
            "sport": int(t.sport), "dport": int(t.dport),
            "seq": int(t.seq), "ack": int(t.ack),
            "flags": str(t.flags), "window": int(t.window),
        }
    if UDP in packet:
        u = packet[UDP]
        result["udp"] = {
            "sport": int(u.sport), "dport": int(u.dport),
            "length": int(u.len) if u.len is not None else None,
        }
    if ICMP in packet:
        i = packet[ICMP]
        result["icmp"] = {"type": int(i.type), "code": int(i.code)}
    return result


def _safe_summary(packet):
    try:
        return str(packet.summary())
    except Exception:
        return "UNKNOWN"


def record(packet, *, direction="OTHER", flow_key=None):
    """Record one analyzed packet and return its stable inspector ID."""
    global _NEXT_ID, _TOTAL_CAPTURED, _TOTAL_DROPPED
    try:
        size = len(packet)
    except Exception:
        size = 0
    now = time.time()
    timestamp = datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    try:
        headers = _headers(packet)
    except Exception:
        headers = {}
    ip = headers.get("ip", {})
    tcp = headers.get("tcp", {})
    udp = headers.get("udp", {})
    if tcp:
        protocol = "TCP"; src_port = tcp.get("sport"); dst_port = tcp.get("dport")
    elif udp:
        protocol = "UDP"; src_port = udp.get("sport"); dst_port = udp.get("dport")
    elif "icmp" in headers:
        protocol = "ICMP"; src_port = dst_port = None
    elif "arp" in headers:
        protocol = "ARP"; src_port = dst_port = None
    elif ip:
        protocol = "IPv6" if ip.get("version") == 6 else "IP"; src_port = dst_port = None
    else:
        protocol = "OTHER"; src_port = dst_port = None

    flow_id = None
    if flow_key is not None:
        try:
            import flow_engine
            flow_id = flow_engine.flow_id_from_key(flow_key, getattr(__import__("state"), "sensor_id", "local"))
        except Exception:
            flow_id = None

    with _LOCK:
        _NEXT_ID += 1
        packet_id = _NEXT_ID
        if len(_BUFFER) == _BUFFER.maxlen:
            _TOTAL_DROPPED += 1
        raw_hex = None
        if _privacy_store_payload():
            try:
                raw_hex = bytes(packet)[:_MAX_RAW_BYTES].hex()
            except Exception:
                raw_hex = None
        row = {
            "packet_id": packet_id,
            "timestamp": timestamp,
            "epoch": now,
            "size": int(size),
            "direction": str(direction),
            "protocol": protocol,
            "src_ip": ip.get("src") or headers.get("arp", {}).get("src_ip"),
            "dst_ip": ip.get("dst") or headers.get("arp", {}).get("dst_ip"),
            "src_port": src_port,
            "dst_port": dst_port,
            "flow_key": str(flow_key) if flow_key is not None else None,
            "flow_id": flow_id,
            "layers": _layer_names(packet),
            "headers": headers,
            "summary": _safe_summary(packet),
            "raw_stored": bool(raw_hex),
            "raw_hex": raw_hex,
        }
        _BUFFER.append(row)
        _TOTAL_CAPTURED += 1
        return packet_id


def list_packets(*, limit=200, query=None, protocol=None, ip=None, port=None, direction=None, flow_id=None, flow_key=None):
    with _LOCK:
        rows = list(_BUFFER)
    rows.reverse()
    q = str(query or "").strip().lower()
    proto = str(protocol or "").strip().upper()
    direction = str(direction or "").strip().upper()
    result = []
    for row in rows:
        if proto and row.get("protocol") != proto:
            continue
        if direction and row.get("direction") != direction:
            continue
        if flow_id and str(row.get("flow_id")) != str(flow_id):
            continue
        if flow_key and str(row.get("flow_key")) != str(flow_key):
            continue
        if ip and str(ip) not in (str(row.get("src_ip")), str(row.get("dst_ip"))):
            continue
        if port:
            try:
                p = int(port)
                if p not in (row.get("src_port"), row.get("dst_port")):
                    continue
            except (TypeError, ValueError):
                continue
        if q:
            hay = " ".join(str(row.get(k, "")) for k in ("packet_id", "timestamp", "protocol", "src_ip", "dst_ip", "src_port", "dst_port", "direction", "summary")).lower()
            if q not in hay:
                continue
        result.append(row.copy())
        if len(result) >= max(1, min(int(limit), 1000)):
            break
    return result


def get(packet_id):
    try:
        packet_id = int(packet_id)
    except (TypeError, ValueError):
        return None
    with _LOCK:
        for row in _BUFFER:
            if row.get("packet_id") == packet_id:
                return row.copy()
    return None


def snapshot():
    with _LOCK:
        return {
            "buffer_size": len(_BUFFER),
            "buffer_capacity": _MAX_PACKETS,
            "captured": _TOTAL_CAPTURED,
            "dropped_from_buffer": _TOTAL_DROPPED,
            "payload_storage": _privacy_store_payload(),
        }
