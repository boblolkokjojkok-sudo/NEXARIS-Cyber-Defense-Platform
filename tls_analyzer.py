# прочек TLS metadata

try:
    from scapy.all import IP, IPv6, TCP
except Exception:
    IP = IPv6 = TCP = None

try:
    from scapy.packet import Raw
except Exception:
    Raw = None

import state
import tls_fingerprint


def _tls_version(value):
    versions = {
        0x0301: "TLS 1.0",
        0x0302: "TLS 1.1",
        0x0303: "TLS 1.2",
        0x0304: "TLS 1.3",
    }
    return versions.get(value, f"0x{value:04x}")


def _record(data):
    if len(data) < 5 or data[0] != 22:
        return None

    record_length = int.from_bytes(data[3:5], "big")
    if record_length <= 0 or len(data) < 5 + record_length:
        return None

    return data[5:5 + record_length]


def _read_extensions(body, offset):
    if offset + 2 > len(body):
        return {}

    extensions_len = int.from_bytes(body[offset:offset + 2], "big")
    offset += 2
    end = min(len(body), offset + extensions_len)
    result = {}

    while offset + 4 <= end:
        extension_type = int.from_bytes(body[offset:offset + 2], "big")
        extension_len = int.from_bytes(body[offset + 2:offset + 4], "big")
        offset += 4
        extension_end = min(end, offset + extension_len)
        result[extension_type] = body[offset:extension_end]
        offset = extension_end

    return result


def _parse_sni(extension):
    if not extension or len(extension) < 5:
        return None

    name_list_len = int.from_bytes(extension[0:2], "big")
    offset = 2
    end = min(len(extension), 2 + name_list_len)

    while offset + 3 <= end:
        name_type = extension[offset]
        name_len = int.from_bytes(extension[offset + 1:offset + 3], "big")
        offset += 3
        value = extension[offset:offset + name_len]
        offset += name_len
        if name_type == 0:
            return value.decode("utf-8", errors="replace")

    return None


def _parse_alpn(extension):
    # ALPN ClientHello: список протоколов
    if not extension or len(extension) < 2:
        return []

    list_len = int.from_bytes(extension[0:2], "big")
    offset = 2
    end = min(len(extension), 2 + list_len)
    result = []

    while offset < end:
        item_len = extension[offset]
        offset += 1
        value = extension[offset:offset + item_len]
        offset += item_len
        if value:
            result.append(value.decode("ascii", errors="replace"))

    return result


def _parse_server_alpn(extension):
    # ALPN ServerHello: выбран один протокол
    if not extension or len(extension) < 2:
        return []

    length = extension[0]
    value = extension[1:1 + length]
    if not value:
        return []

    return [value.decode("ascii", errors="replace")]


def _parse_supported_versions(extension):
    if not extension:
        return []

    # ClientHello uses a one-byte list length, ServerHello uses one u16 version.
    if len(extension) >= 1 and 1 + extension[0] <= len(extension):
        length = extension[0]
        values = []
        offset = 1
        end = min(len(extension), 1 + length)
        while offset + 2 <= end:
            values.append(_tls_version(int.from_bytes(extension[offset:offset + 2], "big")))
            offset += 2
        if values:
            return values

    if len(extension) >= 2:
        return [_tls_version(int.from_bytes(extension[:2], "big"))]

    return []


def parse_tls_client_hello(payload):
    """Безопасный разбор ClientHello без расшифровки TLS."""
    data = bytes(payload)
    record = _record(data)
    if record is None or len(record) < 4 or record[0] != 1:
        return None

    hello_length = int.from_bytes(record[1:4], "big")
    if hello_length <= 0 or len(record) < 4 + hello_length:
        return None

    body = record[4:4 + hello_length]
    if len(body) < 38:
        return None

    legacy_version = int.from_bytes(body[0:2], "big")
    offset = 34

    session_id_len = body[offset]
    offset += 1 + session_id_len
    if offset + 2 > len(body):
        return None

    cipher_len = int.from_bytes(body[offset:offset + 2], "big")
    offset += 2
    if offset + cipher_len > len(body):
        return None

    ciphers = []
    extensions = {}
    supported_groups = []
    ec_point_formats = []
    for index in range(offset, offset + cipher_len, 2):
        if index + 2 <= offset + cipher_len:
            ciphers.append(
                f"0x{int.from_bytes(body[index:index + 2], 'big'):04x}"
            )
    offset += cipher_len

    if offset >= len(body):
        return {
            "type": "ClientHello",
            "legacy_version": _tls_version(legacy_version),
            "version": _tls_version(legacy_version),
            "sni": None,
            "alpn": [],
            "versions": [_tls_version(legacy_version)],
            "ciphers": ciphers[:20],
            "extension_types": [],
            "supported_groups": [],
            "ec_point_formats": [],
        }

    compression_len = body[offset]
    offset += 1 + compression_len
    if offset > len(body):
        return None
    extensions = _read_extensions(body, offset)

    sni = _parse_sni(extensions.get(0))
    alpn = _parse_alpn(extensions.get(16))
    supported_versions = _parse_supported_versions(extensions.get(43))
    supported_groups = []
    sg = extensions.get(10)
    if sg and len(sg) >= 2:
        total = int.from_bytes(sg[:2], "big")
        for i in range(2, min(len(sg), 2 + total), 2):
            if i + 2 <= len(sg): supported_groups.append(f"0x{int.from_bytes(sg[i:i+2], 'big'):04x}")
    ec_point_formats = []
    ep = extensions.get(11)
    if ep and len(ep) >= 1:
        total = ep[0]
        ec_point_formats = [int(x) for x in ep[1:1+total]]

    return {
        "type": "ClientHello",
        "legacy_version": _tls_version(legacy_version),
        "version": supported_versions[0] if supported_versions else _tls_version(legacy_version),
        "sni": sni,
        "alpn": alpn,
        "versions": supported_versions or [_tls_version(legacy_version)],
        "ciphers": ciphers[:20],
        "extension_types": sorted(extensions.keys()),
        "supported_groups": supported_groups,
        "ec_point_formats": ec_point_formats,
    }


def _parse_handshake_payload(payload, handshake_type):
    data = bytes(payload)
    record = _record(data)
    if record is None or len(record) < 4 or record[0] != handshake_type:
        return None

    body_length = int.from_bytes(record[1:4], "big")
    if body_length <= 0 or len(record) < 4 + body_length:
        return None

    return record[4:4 + body_length]


def parse_tls_server_hello(payload):
    """Разбор ServerHello. Для TLS 1.3 берём negotiated version из ext 43."""
    data = bytes(payload)
    record = _record(data)
    if record is None or len(record) < 4 or record[0] != 2:
        return None

    body = _parse_handshake_payload(payload, 2)
    if body is None:
        return None

    if len(body) < 38:
        return None

    legacy_version = _tls_version(int.from_bytes(body[0:2], "big"))
    session_id_len = body[34]
    cipher_offset = 35 + session_id_len
    if cipher_offset + 3 > len(body):
        return None

    cipher = f"0x{int.from_bytes(body[cipher_offset:cipher_offset + 2], 'big'):04x}"
    compression_offset = cipher_offset + 2
    extensions = _read_extensions(body, compression_offset + 1)

    selected_versions = _parse_supported_versions(extensions.get(43))
    negotiated_version = selected_versions[0] if selected_versions else legacy_version
    alpn = _parse_server_alpn(extensions.get(16))

    return {
        "type": "ServerHello",
        "legacy_version": legacy_version,
        "version": negotiated_version,
        "alpn": alpn,
        "cipher": cipher,
    }


def _ip_endpoint(ip, port):
    return (ip, int(port))


def parse_tls_encrypted_extensions(payload):
    """Разбор уже доступного/расшифрованного EncryptedExtensions.

    В обычном пассивном live capture TLS 1.3 это сообщение недоступно
    без session keys, поэтому analyze_packet() его не вызывает.
    """
    body = _parse_handshake_payload(payload, 8)
    if body is None:
        return None

    extensions = _read_extensions(body, 0)
    alpn = _parse_server_alpn(extensions.get(16))
    return {
        "type": "EncryptedExtensions",
        "alpn": alpn,
    }


def _session_key(packet):
    if TCP not in packet:
        return None

    if IP in packet:
        ip = packet[IP]
    elif IPv6 in packet:
        ip = packet[IPv6]
    else:
        return None

    first = _ip_endpoint(ip.src, packet[TCP].sport)
    second = _ip_endpoint(ip.dst, packet[TCP].dport)
    return tuple(sorted((first, second)))


def analyze_packet(packet):
    if TCP is None or TCP not in packet or Raw is None or Raw not in packet:
        return

    payload = bytes(packet[Raw].load)
    if len(payload) < 5 or payload[0] != 22:
        return

    client = parse_tls_client_hello(payload)
    server = parse_tls_server_hello(payload)
    session = _session_key(packet)

    with state.security_lock:
        state.security_tls_packets += 1

        if client is not None:
            state.security_tls_client_hellos += 1
            for version in client["versions"]:
                state.security_tls_offered_versions[version] += 1
            for alpn in client["alpn"]:
                state.security_tls_alpn[alpn] += 1
            for cipher in client["ciphers"]:
                state.security_tls_offered_ciphers[cipher] += 1
            if client["sni"]:
                state.security_tls_sni[client["sni"]] += 1
            fingerprint = tls_fingerprint.fingerprint(client)
            if fingerprint:
                state.tls_fingerprints[fingerprint] += 1
                if session:
                    state.tls_fingerprint_pairs[(session, fingerprint)] += 1
                try:
                    import flow_engine
                    flow_key = flow_engine.make_flow_key(packet[IP].src, packet[TCP].sport, packet[IP].dst, packet[TCP].dport, "TCP")
                    flow_engine.update_metadata(flow_key, {"tls_sni": client.get("sni"), "tls_fingerprint": fingerprint, "application": "HTTPS"})
                except Exception:
                    pass
            if session:
                state.security_tls_pairs[session] += 1
                state.security_tls_client_sessions.add(session)

        elif server is not None:
            state.security_tls_server_hellos += 1
            state.security_tls_negotiated_versions[server["version"]] += 1
            state.security_tls_negotiated_ciphers[server["cipher"]] += 1
            negotiated_alpn = server.get("alpn", [])
            for alpn in negotiated_alpn:
                state.security_tls_negotiated_alpn[alpn] += 1
            if server.get("version") == "TLS 1.3" and not negotiated_alpn:
                state.security_tls13_alpn_unobservable += 1
            if session:
                state.security_tls_pairs[session] += 1
                if session in state.security_tls_client_sessions and session not in state.security_tls_completed_sessions:
                    state.security_tls_completed_sessions.add(session)
                    state.security_tls_completed_handshakes += 1



def get_snapshot():
    with state.security_lock:
        return {
            "packets": state.security_tls_packets,
            "client_hellos": state.security_tls_client_hellos,
            "server_hellos": state.security_tls_server_hellos,
            "completed_handshakes": state.security_tls_completed_handshakes,
            "sni": state.security_tls_sni.most_common(20),
            "offered_versions": state.security_tls_offered_versions.most_common(),
            "negotiated_versions": state.security_tls_negotiated_versions.most_common(),
            "versions": state.security_tls_negotiated_versions.most_common(),
            "alpn": state.security_tls_alpn.most_common(),
            "negotiated_alpn": state.security_tls_negotiated_alpn.most_common(),
            "tls13_alpn_unobservable": state.security_tls13_alpn_unobservable,
            "offered_ciphers": state.security_tls_offered_ciphers.most_common(20),
            "negotiated_ciphers": state.security_tls_negotiated_ciphers.most_common(20),
            "pairs": state.security_tls_pairs.most_common(20),
            "metadata_fingerprints": state.tls_fingerprints.most_common(20),
        }


def reset():
    # состояние хранится в state.reset_runtime()
    return None
