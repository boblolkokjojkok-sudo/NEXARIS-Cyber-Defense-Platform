# общее состояние анализатора

from collections import Counter, defaultdict, deque
import threading
import uuid


# стата трафика
packet_count = 0
total_bytes = 0
rx_packets = 0
rx_bytes = 0
tx_packets = 0
tx_bytes = 0

protocols = Counter()
sources = Counter()
destinations = Counter()
ports = Counter()
tcp_flags = Counter()
tcp_events = Counter()

local_interface_ip = None
local_interface_ipv6 = None


# соединения
connections = defaultdict(lambda: {
    "packets": 0,
    "bytes": 0,
    "protocol": "OTHER"
})

flows = {}

# advanced network analytics (initialized lazily by network_analytics)
analytics_packet_sizes = Counter()
analytics_protocol_packets = Counter()
analytics_protocol_bytes = Counter()
analytics_direction_packets = Counter()
analytics_direction_bytes = Counter()
analytics_new_flows = Counter()
analytics_second_buckets = {}
analytics_hour_buckets = Counter()
analytics_flow_first_seen = {}
analytics_flow_history = deque(maxlen=5000)
analytics_last_update = None

# session / SOC state
session_id = str(uuid.uuid4())
risk_engine_enabled = True
correlation_enabled = True
alerts = {}
incidents = {}
database_enabled = True
database_path = "network_analyzer.db"
api_enabled = False
api_host = "127.0.0.1"
api_port = 8765
# Desktop WPF owns the API lifetime while a live capture is running.
api_persistent = False

tcp_connections = defaultdict(lambda: {
    "packets": 0,
    "bytes": 0,
    "state": "UNKNOWN",
    "first_seen": None,
    "last_seen": None,
    "rx_packets": 0,
    "rx_bytes": 0,
    "tx_packets": 0,
    "tx_bytes": 0,
    "other_packets": 0,
    "other_bytes": 0,
    "initiator": None,
    "responder": None,
    "syn_seen": False,
    "syn_ack_seen": False,
    "handshake_complete": False,
    "fin_initiator": False,
    "fin_responder": False,
    "fin_seq_initiator": None,
    "fin_seq_responder": None,
    "fin_ack_initiator": False,
    "fin_ack_responder": False,
    "close_reason": None,
    "time_wait_until": None,
    "seen_segments": {
        "initiator": deque(maxlen=500),
        "responder": deque(maxlen=500)
    },
    "data_segments": 0,
    "next_seq": {
        "initiator": None,
        "responder": None
    },
    "retransmissions": 0,
    "duplicate_acks": 0,
    "retransmissions_tx": 0,
    "retransmissions_rx": 0,
    "duplicate_acks_tx": 0,
    "duplicate_acks_rx": 0,
    "duplicate_ack_streak": {
        "initiator": 0,
        "responder": 0
    },
    "fast_retransmit_candidates": 0,
    "fast_retransmit_candidate_side": {
        "initiator": 0,
        "responder": 0
    },
    "last_ack": {
        "initiator": None,
        "responder": None
    },
    "last_window_size": {
        "initiator": None,
        "responder": None
    },
    "rtt_pending": {
        "initiator": [],
        "responder": []
    },
    "rtt_samples": [],
    "rtt_min": None,
    "rtt_max": None,
    "rtt_sum": 0.0,
    "rtt_outliers": 0
})


# security
security_lock = threading.Lock()
security_events = deque(maxlen=500)
security_event_counts = Counter()

security_source_packets = Counter()
security_source_bytes = Counter()
security_source_connections = Counter()
security_destination_packets = Counter()
security_destination_bytes = Counter()
security_destination_connections = Counter()
security_port_packets = Counter()
security_port_bytes = Counter()
security_port_connections = Counter()
security_port_protocols = defaultdict(Counter)

# DNS
security_dns_packets = 0
security_dns_queries = 0
security_dns_responses = 0
security_dns_query_names = Counter()
security_dns_query_types = Counter()

# ICMP
security_icmp_packets = 0
security_icmp_types = Counter()
security_icmp_echo_requests = 0
security_icmp_echo_replies = 0
security_icmp_pairs = Counter()

# HTTP / HTTPS
security_http_packets = 0
security_https_packets = 0
security_http_methods = Counter()
security_http_hosts = Counter()


# ARP
arp_packets = 0
arp_requests = 0
arp_replies = 0
arp_ip_macs = defaultdict(set)
arp_pairs = Counter()
arp_last_activity = Counter()


# IPv6
ipv6_packets = 0
ipv6_bytes = 0
ipv6_sources = Counter()
ipv6_destinations = Counter()
ipv6_protocols = Counter()
ipv6_icmp_types = Counter()


# application protocols
application_packets = Counter()
application_bytes = Counter()
application_flows = Counter()
application_dhcp_types = Counter()


# TLS
security_tls_packets = 0
security_tls_client_hellos = 0
security_tls_server_hellos = 0
security_tls_sni = Counter()
security_tls_offered_versions = Counter()
security_tls_negotiated_versions = Counter()
security_tls_alpn = Counter()
security_tls_negotiated_alpn = Counter()
security_tls13_alpn_unobservable = 0
security_tls_offered_ciphers = Counter()
security_tls_negotiated_ciphers = Counter()
security_tls_pairs = Counter()
security_tls_client_sessions = set()
security_tls_completed_sessions = set()
security_tls_completed_handshakes = 0
tls_fingerprints = Counter()
tls_fingerprint_pairs = Counter()

# QUIC / HTTP3 metadata
quic_packets = 0
quic_long_headers = 0
quic_versions = Counter()


# состояние PCAP и отчёта
pcap_lock = threading.Lock()
pcap_save_enabled = False
pcap_path = None
last_report_path = None
capture_started_at = None
capture_interface_name = None
capture_mode = "IDLE"
capture_status = "IDLE"
capture_error = None
replay_path = None

# Sensor identity / pipeline runtime
sensor_id = "local"
pipeline_fast_path = True
pipeline_queue_maxsize = 20000
pipeline_workers = 2
pipeline_dropped_packets = 0
pipeline_processed_packets = 0
pipeline_queue_depth = 0
flow_idle_timeout = 300
flow_gc_interval = 30
flow_gc_enabled = True
flow_gc_max_remove = 5000

# ошибки модулей анализатора
analysis_errors = Counter()
analysis_last_errors = {}


# состояние программы
running = False
change_filter = False
time_wait_cleanup = True
TIME_WAIT_TIMEOUT = 60
suppress_packet_print = True


# фильтр
filter_protocol = "ALL"
filter_ip = None
filter_port = None
filter_mode = None


# блокировки
stats_lock = threading.Lock()
filter_lock = threading.Lock()


def reset_runtime():
    """Сбрасывает статистику текущего сеанса."""
    global packet_count
    global total_bytes
    global rx_packets, rx_bytes, tx_packets, tx_bytes
    global local_interface_ip, local_interface_ipv6
    global security_dns_packets, security_dns_queries, security_dns_responses
    global security_icmp_packets, security_icmp_echo_requests, security_icmp_echo_replies
    global security_http_packets, security_https_packets
    global arp_packets, arp_requests, arp_replies
    global ipv6_packets, ipv6_bytes
    global security_tls_packets, security_tls_client_hellos, security_tls_server_hellos, security_tls_completed_handshakes, security_tls13_alpn_unobservable
    global quic_packets, quic_long_headers
    global pcap_path, last_report_path, capture_started_at, capture_interface_name
    global replay_path, capture_mode, capture_status, capture_error, suppress_packet_print, running
    global session_id, database_enabled, database_path, risk_engine_enabled, correlation_enabled
    global sensor_id, pipeline_fast_path, pipeline_queue_maxsize, pipeline_workers, pipeline_dropped_packets, pipeline_processed_packets, pipeline_queue_depth, flow_idle_timeout, flow_gc_interval, flow_gc_enabled, flow_gc_max_remove

    with stats_lock:
        packet_count = 0
        total_bytes = 0
        rx_packets = 0
        rx_bytes = 0
        tx_packets = 0
        tx_bytes = 0

        protocols.clear()
        sources.clear()
        destinations.clear()
        ports.clear()
        tcp_flags.clear()
        tcp_events.clear()
        connections.clear()
        flows.clear()
        tcp_connections.clear()
        alerts.clear()
        incidents.clear()
        analytics_packet_sizes.clear()
        analytics_protocol_packets.clear()
        analytics_protocol_bytes.clear()
        analytics_direction_packets.clear()
        analytics_direction_bytes.clear()
        analytics_new_flows.clear()
        analytics_second_buckets.clear()
        analytics_hour_buckets.clear()
        analytics_flow_first_seen.clear()
        analytics_flow_history.clear()
        pipeline_dropped_packets = 0
        pipeline_processed_packets = 0
        pipeline_queue_depth = 0

        ipv6_packets = 0
        ipv6_bytes = 0
        ipv6_sources.clear()
        ipv6_destinations.clear()
        ipv6_protocols.clear()
        ipv6_icmp_types.clear()

    with security_lock:
        security_events.clear()
        security_event_counts.clear()
        security_source_packets.clear()
        security_source_bytes.clear()
        security_source_connections.clear()
        security_destination_packets.clear()
        security_destination_bytes.clear()
        security_destination_connections.clear()
        security_port_packets.clear()
        security_port_bytes.clear()
        security_port_connections.clear()
        security_port_protocols.clear()

        security_dns_packets = 0
        security_dns_queries = 0
        security_dns_responses = 0
        security_dns_query_names.clear()
        security_dns_query_types.clear()

        security_icmp_packets = 0
        security_icmp_types.clear()
        security_icmp_echo_requests = 0
        security_icmp_echo_replies = 0
        security_icmp_pairs.clear()

        security_http_packets = 0
        security_https_packets = 0
        security_http_methods.clear()
        security_http_hosts.clear()

        arp_packets = 0
        arp_requests = 0
        arp_replies = 0
        arp_ip_macs.clear()
        arp_pairs.clear()
        arp_last_activity.clear()

        application_packets.clear()
        application_bytes.clear()
        application_flows.clear()
        application_dhcp_types.clear()

        security_tls_packets = 0
        security_tls_client_hellos = 0
        security_tls_server_hellos = 0
        security_tls_sni.clear()
        security_tls_offered_versions.clear()
        security_tls_negotiated_versions.clear()
        security_tls_alpn.clear()
        security_tls_negotiated_alpn.clear()
        security_tls13_alpn_unobservable = 0
        security_tls_offered_ciphers.clear()
        security_tls_negotiated_ciphers.clear()
        security_tls_pairs.clear()
        security_tls_client_sessions.clear()
        security_tls_completed_sessions.clear()
        security_tls_completed_handshakes = 0
        tls_fingerprints.clear()
        tls_fingerprint_pairs.clear()
        quic_packets = 0
        quic_long_headers = 0
        quic_versions.clear()

    with stats_lock:
        analysis_errors.clear()
        analysis_last_errors.clear()
        analytics_last_update = None

    local_interface_ip = None
    local_interface_ipv6 = None
    pcap_path = None
    last_report_path = None
    capture_started_at = None
    capture_interface_name = None
    replay_path = None
    capture_mode = "IDLE"
    capture_status = "IDLE"
    capture_error = None
    running = False
    suppress_packet_print = True
    session_id = str(uuid.uuid4())
    risk_engine_enabled = True
    correlation_enabled = True
    try:
        import behavioral_intelligence
        behavioral_intelligence.reset()
    except Exception:
        pass

    try:
        import risk_engine
        risk_engine.reset()
    except Exception:
        pass

    try:
        import config_manager
        cfg = config_manager.load_config()
        database_enabled = bool(cfg.get("sqlite", {}).get("enabled", True))
        database_path = str(cfg.get("sqlite", {}).get("path", "network_analyzer.db"))
        pipeline_cfg = cfg.get("capture_pipeline", {})
        pipeline_fast_path = bool(pipeline_cfg.get("enabled", True))
        pipeline_queue_maxsize = max(100, int(pipeline_cfg.get("queue_maxsize", 20000)))
        pipeline_workers = max(1, int(pipeline_cfg.get("workers", 2)))
        flow_cfg = cfg.get("flow_gc", {})
        flow_idle_timeout = max(1, int(flow_cfg.get("idle_timeout_seconds", 300)))
        flow_gc_interval = max(1, int(flow_cfg.get("interval_seconds", 30)))
        flow_gc_enabled = bool(flow_cfg.get("enabled", True))
        flow_gc_max_remove = max(1, int(flow_cfg.get("max_remove_per_cycle", 5000)))
        sensor_id = str(cfg.get("sensor_id", sensor_id) or "local")
    except Exception:
        database_enabled = True
        database_path = "network_analyzer.db"
        # Preserve API lifecycle/CLI settings when runtime state is reset.
api_enabled = False
api_host = "127.0.0.1"
api_port = 8765
