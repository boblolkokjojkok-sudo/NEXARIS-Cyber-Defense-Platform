# security-анализ

from collections import Counter, defaultdict, deque
import threading
import time

from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, Raw

import baseline
import state
from security_events import add_event, create_event
import event_correlation


WINDOW_SECONDS = 30
FLOW_TIMEOUT = 90
EVENT_COOLDOWN = 30

_lock = threading.Lock()
_started_at = time.time()

_packet_times = deque()
_packet_sizes = deque()
_syn_times = deque()
_synack_times = deque()
_rst_times = deque()
_completed_times = deque()

_tcp_flows = {}
_source_short_connections = defaultdict(deque)
_source_syn = defaultdict(deque)
_source_syn_targets = defaultdict(deque)
_source_rst = defaultdict(deque)
_source_targets = defaultdict(deque)
_pair_syn = defaultdict(deque)
_pair_ports = defaultdict(set)
_sweep_targets = defaultdict(deque)
_sweep_syn = defaultdict(deque)

_last_alert = {}


def _now():
    return time.time()


def _purge_deque(items, now, max_age=WINDOW_SECONDS):
    border = now - max_age
    while items and items[0] < border:
        items.popleft()


def _item_timestamp(item):
    if isinstance(item, (tuple, list)):
        if not item:
            return None
        return float(item[0])
    return float(item)


def _purge_map_deque(mapping, now, max_age=WINDOW_SECONDS):
    border = now - max_age
    for key in list(mapping):
        items = mapping[key]
        while items:
            timestamp = _item_timestamp(items[0])
            if timestamp is None or timestamp >= border:
                break
            items.popleft()
        if not items:
            del mapping[key]


def _flow_key(ip, tcp):
    first = (ip.src, int(tcp.sport))
    second = (ip.dst, int(tcp.dport))
    return tuple(sorted((first, second)))


def _is_duplicate_alert(event_type, source_ip, destination_ip, destination_port, now):
    key = (event_type, source_ip, destination_ip, destination_port)
    previous = _last_alert.get(key)
    if previous is not None and now - previous < EVENT_COOLDOWN:
        return True
    _last_alert[key] = now
    return False


def _emit(event_type, severity, description, source_ip=None, destination_ip=None,
          source_port=None, destination_port=None, evidence=None, now=None):
    now = _now() if now is None else now

    if _is_duplicate_alert(
        event_type,
        source_ip,
        destination_ip,
        destination_port,
        now
    ):
        return

    add_event(
        create_event(
            event_type,
            severity,
            description,
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            evidence=evidence
        )
    )


def _record_top(packet, protocol):
    packet_size = len(packet)
    ip = packet[IP]

    with state.security_lock:
        state.security_source_packets[ip.src] += 1
        state.security_source_bytes[ip.src] += packet_size
        state.security_destination_packets[ip.dst] += 1
        state.security_destination_bytes[ip.dst] += packet_size

        if TCP in packet:
            sport = int(packet[TCP].sport)
            dport = int(packet[TCP].dport)
            state.security_port_packets[dport] += 1
            state.security_port_bytes[dport] += packet_size
            state.security_port_protocols[dport][protocol] += 1

            state.security_port_packets[sport] += 1
            state.security_port_bytes[sport] += packet_size
            state.security_port_protocols[sport][protocol] += 1

        elif UDP in packet:
            sport = int(packet[UDP].sport)
            dport = int(packet[UDP].dport)
            state.security_port_packets[dport] += 1
            state.security_port_bytes[dport] += packet_size
            state.security_port_protocols[dport][protocol] += 1

            state.security_port_packets[sport] += 1
            state.security_port_bytes[sport] += packet_size
            state.security_port_protocols[sport][protocol] += 1


def _record_rate(packet, now):
    _packet_times.append(now)
    _packet_sizes.append((now, len(packet)))
    _purge_deque(_packet_times, now)
    border = now - WINDOW_SECONDS
    while _packet_sizes and _packet_sizes[0][0] < border:
        _packet_sizes.popleft()


def _window_duration(now, items):
    if not items:
        return 1.0

    first_timestamp = _item_timestamp(items[0])
    if first_timestamp is None:
        return 1.0

    return max(1.0, min(WINDOW_SECONDS, now - first_timestamp))


def _record_tcp(packet, now):
    ip = packet[IP]
    tcp = packet[TCP]
    flags = int(tcp.flags)
    syn = bool(flags & 0x02)
    ack = bool(flags & 0x10)
    fin = bool(flags & 0x01)
    rst = bool(flags & 0x04)
    syn_ack = syn and ack
    key = _flow_key(ip, tcp)

    flow = _tcp_flows.get(key)
    if flow is None:
        flow = {
            "first_seen": now,
            "last_seen": now,
            "src": ip.src,
            "dst": ip.dst,
            "sport": int(tcp.sport),
            "dport": int(tcp.dport),
            "initiator": None,
            "syn": False,
            "syn_ack": False,
            "handshake": False,
            "closed": False,
            "rst": False,
            "fin": False,
            "packets": 0,
            "bytes": 0,
        }
        _tcp_flows[key] = flow

    flow["last_seen"] = now
    flow["packets"] += 1
    flow["bytes"] += len(packet)

    if syn and not ack and not flow.get("syn"):
        flow["initiator"] = (ip.src, int(tcp.sport))
        flow["syn"] = True
        with state.security_lock:
            state.security_source_connections[ip.src] += 1
            state.security_destination_connections[ip.dst] += 1
            state.security_port_connections[int(tcp.dport)] += 1
        _syn_times.append(now)
        _source_syn[ip.src].append(now)
        _source_syn_targets[ip.src].append((now, ip.dst, int(tcp.dport)))
        _pair_syn[(ip.src, ip.dst)].append(now)
        _pair_ports[(ip.src, ip.dst)].add(int(tcp.dport))
        _source_targets[ip.src].append((now, ip.dst))

    if syn_ack:
        flow["syn_ack"] = True
        _synack_times.append(now)

    if ack and flow["syn"] and flow["syn_ack"] and not flow["handshake"]:
        initiator = flow["initiator"]
        if initiator is not None and ip.src == initiator[0] and int(tcp.sport) == initiator[1]:
            flow["handshake"] = True
            _completed_times.append(now)


    if rst:
        flow["rst"] = True
        _rst_times.append(now)
        _source_rst[ip.src].append(now)

    if fin:
        flow["fin"] = True

    if (rst or fin) and not flow["closed"]:
        flow["closed"] = True
        duration = now - flow["first_seen"]
        if duration <= 1.0:
            initiator = flow.get("initiator")
            if initiator is not None:
                _source_short_connections[initiator[0]].append(now)

    return flow


def _record_dns(packet):
    global _started_at

    if DNS not in packet:
        return

    src_port = None
    dst_port = None

    if UDP in packet:
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)
    elif TCP in packet:
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)

    if src_port != 53 and dst_port != 53:
        return

    dns = packet[DNS]

    with state.security_lock:
        state.security_dns_packets += 1

        if int(getattr(dns, "qr", 0)) == 0:
            state.security_dns_queries += 1
        else:
            state.security_dns_responses += 1

        qd = getattr(dns, "qd", None)
        if qd is not None and isinstance(qd, DNSQR):
            try:
                name = bytes(qd.qname).rstrip(b".").decode("utf-8", errors="replace")
            except Exception:
                name = "<decode-error>"

            if name:
                state.security_dns_query_names[name] += 1

            try:
                state.security_dns_query_types[str(qd.qtype)] += 1
            except Exception:
                state.security_dns_query_types["UNKNOWN"] += 1


def _record_icmp(packet):
    if ICMP not in packet:
        return

    icmp = packet[ICMP]
    ip = packet[IP]
    icmp_type = int(getattr(icmp, "type", -1))
    icmp_code = int(getattr(icmp, "code", -1))

    with state.security_lock:
        state.security_icmp_packets += 1
        state.security_icmp_types[(icmp_type, icmp_code)] += 1
        state.security_icmp_pairs[(ip.src, ip.dst, icmp_type, icmp_code)] += 1

        if icmp_type == 8:
            state.security_icmp_echo_requests += 1
        elif icmp_type == 0:
            state.security_icmp_echo_replies += 1


def _record_http_https(packet):
    if TCP not in packet:
        return

    tcp = packet[TCP]
    port = int(tcp.dport)
    sport = int(tcp.sport)

    is_http = port == 80 or sport == 80
    is_https = port == 443 or sport == 443

    if not is_http and not is_https:
        return

    with state.security_lock:
        if is_http:
            state.security_http_packets += 1
        if is_https:
            state.security_https_packets += 1

    if not is_http or Raw not in packet:
        return

    try:
        payload = bytes(packet[Raw].load[:512])
        text = payload.decode("latin-1", errors="ignore")
    except Exception:
        return

    first_line = text.split("\r\n", 1)[0]
    parts = first_line.split()

    if parts and parts[0] in {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT"}:
        with state.security_lock:
            state.security_http_methods[parts[0]] += 1

    for header in text.split("\r\n"):
        if header.lower().startswith("host:"):
            host = header.split(":", 1)[1].strip()
            if host:
                with state.security_lock:
                    state.security_http_hosts[host] += 1
            break


def _purge_runtime(now):
    _purge_deque(_syn_times, now)
    _purge_deque(_synack_times, now)
    _purge_deque(_rst_times, now)
    _purge_deque(_completed_times, now)

    _purge_map_deque(_source_syn, now)
    _purge_map_deque(_source_syn_targets, now)
    _purge_map_deque(_source_rst, now)

    border = now - WINDOW_SECONDS
    for key in list(_pair_syn):
        items = _pair_syn[key]
        while items and items[0] < border:
            items.popleft()
        if not items:
            del _pair_syn[key]
            _pair_ports.pop(key, None)

    for source in list(_source_targets):
        items = _source_targets[source]
        while items and items[0][0] < border:
            items.popleft()
        if not items:
            del _source_targets[source]

    for source in list(_source_short_connections):
        items = _source_short_connections[source]
        _purge_deque(items, now)
        if not items:
            del _source_short_connections[source]

    for key in list(_tcp_flows):
        flow = _tcp_flows[key]
        if now - flow["last_seen"] > FLOW_TIMEOUT:
            del _tcp_flows[key]


def _detect_syn_scan(now):
    for (source_ip, destination_ip), items in list(_pair_syn.items()):
        _purge_deque(items, now)
        if len(items) < 12:
            continue

        ports = _pair_ports.get((source_ip, destination_ip), set())
        if len(ports) < 10:
            continue

        pair_flows = [
            flow for flow in _tcp_flows.values()
            if (
                flow["src"] == source_ip
                and flow["dst"] == destination_ip
                and flow.get("initiator") is not None
                and now - flow["first_seen"] <= WINDOW_SECONDS
            )
        ]

        completed = sum(1 for flow in pair_flows if flow["handshake"])
        failed = sum(1 for flow in pair_flows if flow["rst"] and not flow["handshake"])

        if len(ports) >= 30 or (len(items) >= 30 and completed <= max(2, len(items) // 10)):
            severity = "HIGH"
        elif len(ports) >= 20 or len(items) >= 20:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        _emit(
            "Possible TCP SYN scan",
            severity,
            "Возможный признак перебора TCP портов; событие требует проверки.",
            source_ip=source_ip,
            destination_ip=destination_ip,
            evidence=[
                f"SYN packets: {len(items)}",
                f"Unique destination ports: {len(ports)}",
                f"Completed connections: {completed}",
                f"Failed connections: {failed}",
            ],
            now=now
        )


def _detect_port_sweep(now):
    sweep = defaultdict(set)
    syn_counts = Counter()

    for source_ip, items in list(_source_syn_targets.items()):
        for item in items:
            timestamp = _item_timestamp(item)
            if timestamp is None or now - timestamp > WINDOW_SECONDS:
                continue

            destination_ip = item[1] if len(item) > 1 else None
            destination_port = int(item[2]) if len(item) > 2 else None

            if destination_ip is None or destination_port is None:
                continue
            if not _is_unicast_ip(destination_ip):
                continue

            sweep[(source_ip, destination_port)].add(destination_ip)
            syn_counts[(source_ip, destination_port)] += 1

    common_service_ports = {22, 80, 443}

    for (source_ip, destination_port), targets in sweep.items():
        target_count = len(targets)
        syn_count = syn_counts[(source_ip, destination_port)]
        minimum_targets = 20 if destination_port in common_service_ports else 10

        if target_count < minimum_targets or syn_count < max(12, target_count):
            continue

        source_flows = [
            flow for flow in _tcp_flows.values()
            if (
                flow.get("initiator") is not None
                and flow["initiator"][0] == source_ip
                and flow.get("dport") == destination_port
                and now - flow["first_seen"] <= WINDOW_SECONDS
            )
        ]
        completed = sum(1 for flow in source_flows if flow["handshake"])
        attempted = len(source_flows)
        completion_ratio = completed / attempted if attempted else 0.0

        # обычные подключения к общему сервису редко требуют события
        if target_count < 35 and completion_ratio >= 0.70:
            continue

        if target_count >= 50 and completion_ratio < 0.40:
            severity = "HIGH"
        elif target_count >= 30 and completion_ratio < 0.50:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        _emit(
            "Possible TCP port sweep",
            severity,
            "Один источник наблюдается с SYN к большому числу узлов на одном TCP-порту.",
            source_ip=source_ip,
            destination_port=int(destination_port),
            evidence=[
                f"Target hosts: {target_count}",
                f"SYN observations: {syn_count}",
                f"Initiated TCP flows: {attempted}",
                f"Completed connections: {completed}",
                f"SYN completion ratio: {completion_ratio * 100:.1f}%",
                "Индикатор пассивного наблюдения, а не доказательство атаки.",
            ],
            now=now
        )


def _is_unicast_ip(value):
    try:
        import ipaddress
        address = ipaddress.ip_address(value)
        return not (
            address.is_multicast
            or address.is_unspecified
            or address.is_loopback
            or address.is_broadcast
        )
    except Exception:
        return True


def _detect_host_scan(now):
    target_map = defaultdict(set)
    syn_map = Counter()

    for source_ip, items in list(_source_syn_targets.items()):
        for item in items:
            timestamp = _item_timestamp(item)
            destination_ip = item[1] if len(item) > 1 else None
            if timestamp is None or destination_ip is None:
                continue
            if now - timestamp > WINDOW_SECONDS:
                continue
            if not _is_unicast_ip(destination_ip):
                continue
            target_map[source_ip].add(destination_ip)
            syn_map[source_ip] += 1

    for source_ip, targets in target_map.items():
        syn_count = syn_map[source_ip]
        if len(targets) < 15 or syn_count < 15:
            continue

        source_flows = [
            flow for flow in _tcp_flows.values()
            if (
                flow.get("initiator") is not None
                and flow["initiator"][0] == source_ip
                and now - flow["first_seen"] <= WINDOW_SECONDS
            )
        ]
        completed = sum(1 for flow in source_flows if flow["handshake"])
        failed = sum(1 for flow in source_flows if flow["rst"] and not flow["handshake"])
        attempted_flows = len(source_flows)
        completion_ratio = completed / attempted_flows if attempted_flows else 0.0

        # обычный клиентский трафик обычно завершает большинство соединений
        if len(targets) < 25 and completion_ratio >= 0.50:
            continue
        if len(targets) < 40 and completion_ratio >= 0.75:
            continue

        if len(targets) >= 50 and completion_ratio < 0.40:
            severity = "HIGH"
        elif len(targets) >= 35 and completion_ratio < 0.50:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        _emit(
            "Possible host scan",
            severity,
            "Один источник отправляет SYN к большому числу узлов; событие требует сопоставления с обычной ролью узла.",
            source_ip=source_ip,
            evidence=[
                f"Target hosts from SYN: {len(targets)}",
                f"SYN packets: {syn_count}",
                f"Initiated TCP flows: {attempted_flows}",
                f"Completed connections: {completed}",
                f"Failed connections: {failed}",
                f"SYN completion ratio: {completion_ratio * 100:.1f}%",
            ],
            now=now
        )


def _detect_syn_flood(now):
    _purge_deque(_syn_times, now)
    _purge_deque(_synack_times, now)
    _purge_deque(_completed_times, now)

    window = _window_duration(now, _packet_times)
    syn_rate = len(_syn_times) / window
    synack_rate = len(_synack_times) / window
    completed_rate = len(_completed_times) / window

    local_ip = state.local_interface_ip
    local_syn_count = 0

    if local_ip is None:
        return

    if local_ip is not None:
        local_syn_count = sum(
            1 for flow in _tcp_flows.values()
            if (
                flow.get("dst") == local_ip
                and flow.get("first_seen", 0) >= now - WINDOW_SECONDS
                and flow.get("initiator") is not None
            )
        )

    baseline_data = baseline.get_baseline()
    baseline_syn = baseline_data.get("syn_per_sec", 0.0)

    threshold = max(
        20.0,
        baseline_syn * 4 if baseline_syn > 0 else 0.0
    )

    if syn_rate < threshold:
        return

    success_ratio = completed_rate / syn_rate if syn_rate else 1.0

    if local_ip is not None and local_syn_count < 20:
        return

    if syn_rate >= max(50.0, threshold * 2) and success_ratio < 0.30:
        severity = "HIGH"
    elif syn_rate >= threshold and success_ratio < 0.50:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    _emit(
        "Possible SYN flood indicator",
        severity,
        "Наблюдается повышенная интенсивность TCP SYN; это только defensive-индикатор и требует проверки.",
        destination_ip=local_ip,
        evidence=[
            f"SYN rate: {syn_rate:.2f}/sec",
            f"SYN/ACK rate: {synack_rate:.2f}/sec",
            f"Completed handshake rate: {completed_rate:.2f}/sec",
            f"SYN success ratio: {success_ratio * 100:.1f}%",
            f"Baseline SYN rate: {baseline_syn:.2f}/sec",
        ],
        now=now
    )


def _detect_connection_anomalies(now):
    for source_ip, items in list(_source_short_connections.items()):
        _purge_deque(items, now)
        if len(items) < 10:
            continue

        severity = "HIGH" if len(items) >= 30 else "MEDIUM" if len(items) >= 20 else "LOW"

        _emit(
            "Unusual short TCP connection rate",
            severity,
            "Обнаружено много коротких TCP-соединений от одного источника.",
            source_ip=source_ip,
            evidence=[
                f"Short connections in {WINDOW_SECONDS}s: {len(items)}",
                "Короткие соединения сами по себе не доказывают вредоносную активность.",
            ],
            now=now
        )

    for source_ip, items in list(_source_rst.items()):
        _purge_deque(items, now)
        if len(items) < 15:
            continue

        severity = "HIGH" if len(items) >= 50 else "MEDIUM" if len(items) >= 25 else "LOW"
        _emit(
            "Unusual TCP RST activity",
            severity,
            "Отмечено необычно большое количество TCP RST от одного источника.",
            source_ip=source_ip,
            evidence=[
                f"RST packets in {WINDOW_SECONDS}s: {len(items)}",
                "Причина может быть как сетевой, так и прикладной.",
            ],
            now=now
        )

    for source_ip, targets in list(_source_targets.items()):
        unique_targets = {
            item[1] for item in targets
            if now - item[0] <= WINDOW_SECONDS
            and _is_unicast_ip(item[1])
        }
        if len(unique_targets) < 20:
            continue

        syn_targets = {
            item[1]
            for item in _source_syn_targets.get(source_ip, ())
            if len(item) > 1 and _is_unicast_ip(item[1])
        }
        # обычный поток к нескольким узлам не считаем индикатором сам по себе
        if len(syn_targets) < 15:
            continue

        severity = "HIGH" if len(unique_targets) >= 50 else "MEDIUM"
        _emit(
            "Unusual connection target count",
            severity,
            "Один источник обращается к необычно большому числу узлов за короткий период.",
            source_ip=source_ip,
            evidence=[
                f"Unique targets in {WINDOW_SECONDS}s: {len(unique_targets)}",
                f"Unique SYN targets: {len(syn_targets)}",
                "Требуется сопоставление с нормальной ролью этого узла.",
            ],
            now=now
        )


def _detect_baseline_change(now):
    if not _packet_times:
        return

    window = _window_duration(now, _packet_times)
    current_packets = len(_packet_times) / window
    current_bytes = sum(size for _, size in _packet_sizes) / window
    base = baseline.get_baseline()

    base_packets = base.get("packets_per_sec", 0.0)
    base_bytes = base.get("bytes_per_sec", 0.0)

    packet_spike = base_packets > 0 and current_packets > max(50.0, base_packets * 4)
    byte_spike = base_bytes > 0 and current_bytes > max(64 * 1024, base_bytes * 4)

    if not packet_spike and not byte_spike:
        return

    evidence = [
        f"Current packets/sec: {current_packets:.2f}",
        f"Baseline packets/sec: {base_packets:.2f}",
        f"Current bytes/sec: {current_bytes:.2f}",
        f"Baseline bytes/sec: {base_bytes:.2f}",
    ]

    _emit(
        "Traffic baseline deviation",
        "MEDIUM",
        "Обнаружено отклонение интенсивности трафика от собранного baseline.",
        evidence=evidence,
        now=now
    )


def get_security_snapshot():
    now = _now()

    with _lock:
        _purge_runtime(now)

        for items in (
            _syn_times,
            _synack_times,
            _rst_times,
            _completed_times,
        ):
            _purge_deque(items, now)

        unique_hosts = set()
        unique_ports = set()

        for flow in _tcp_flows.values():
            if now - flow["last_seen"] <= WINDOW_SECONDS:
                unique_hosts.add(flow["src"])
                unique_hosts.add(flow["dst"])
                unique_ports.add(flow["sport"])
                unique_ports.add(flow["dport"])

        window = _window_duration(now, _packet_times)
        packets_per_sec = len(_packet_times) / window
        bytes_per_sec = sum(size for _, size in _packet_sizes) / window
        syn_per_sec = len(_syn_times) / window
        rst_per_sec = len(_rst_times) / window
        completed_per_sec = len(_completed_times) / window
        recent_flows = [
            flow for flow in _tcp_flows.values()
            if now - flow["first_seen"] <= WINDOW_SECONDS
        ]
        initiated = [flow for flow in recent_flows if flow.get("syn")]
        completed = [flow for flow in initiated if flow.get("handshake")]
        incomplete = len(initiated) - len(completed)
        rst_after_syn = sum(1 for flow in initiated if flow.get("rst"))
        syn_success_ratio = (len(completed) / len(initiated) * 100) if initiated else 100.0

        return {
            "packets_per_sec": packets_per_sec,
            "bytes_per_sec": bytes_per_sec,
            "tcp_connections": len(recent_flows),
            "syn_per_sec": syn_per_sec,
            "rst_per_sec": rst_per_sec,
            "synack_per_sec": len(_synack_times) / window,
            "completed_per_sec": completed_per_sec,
            "unique_hosts": len(unique_hosts),
            "unique_ports": len(unique_ports),
            "window_seconds": window,
            "syn_packets": len(initiated),
            "completed_handshakes": len(completed),
            "incomplete_handshakes": incomplete,
            "rst_after_syn": rst_after_syn,
            "syn_success_ratio": syn_success_ratio,
        }


def analyze_packet(packet):
    if IP not in packet:
        return

    now = _now()
    protocol = "OTHER"

    if TCP in packet:
        protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMP in packet:
        protocol = "ICMP"

    with _lock:
        _record_rate(packet, now)
        _record_top(packet, protocol)

        if TCP in packet:
            flow = _record_tcp(packet, now)
            initiator = flow.get("initiator")
            if initiator is not None:
                key = _flow_key(packet[IP], packet[TCP])
    
        _record_dns(packet)
        _record_icmp(packet)
        _record_http_https(packet)
        _purge_runtime(now)

        _detect_syn_scan(now)
        _detect_port_sweep(now)
        _detect_host_scan(now)
        _detect_syn_flood(now)
        _detect_connection_anomalies(now)
        _detect_baseline_change(now)
        event_correlation.correlate()


def reset():
    global _started_at

    with _lock:
        _started_at = _now()
        _packet_times.clear()
        _packet_sizes.clear()
        _syn_times.clear()
        _synack_times.clear()
        _rst_times.clear()
        _completed_times.clear()
        _tcp_flows.clear()
        _source_short_connections.clear()
        _source_syn.clear()
        _source_syn_targets.clear()
        _source_rst.clear()
        _source_targets.clear()
        _pair_syn.clear()
        _pair_ports.clear()
        _sweep_targets.clear()
        _sweep_syn.clear()
        _last_alert.clear()
