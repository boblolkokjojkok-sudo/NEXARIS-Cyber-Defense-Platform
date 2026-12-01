# разбор сохранённого PCAP

from pathlib import Path

from scapy.utils import PcapReader

import state
import baseline
import timeline
import security_analyzer
import arp_analyzer
import ipv6_analyzer
import application_analyzer
import tls_analyzer
import event_correlation
from packet_analyzer import analyze_packet


def _reset_analysis():
    state.reset_runtime()
    baseline.reset()
    timeline.reset()
    security_analyzer.reset()
    arp_analyzer.reset()
    ipv6_analyzer.reset()
    application_analyzer.reset()
    tls_analyzer.reset()
    event_correlation.reset()
    # Replay must start from a clean intelligence/evidence graph; otherwise
    # live state can leak into the offline session.
    for module_name in (
        "flow_engine", "behavioral_intelligence", "host_intelligence",
        "process_intelligence", "packet_store", "network_analytics",
        "alert_manager", "incident_manager", "detection_pipeline",
    ):
        try:
            module = __import__(module_name)
            reset = getattr(module, "reset", None)
            if callable(reset):
                reset()
        except Exception:
            pass

    with state.filter_lock:
        state.filter_protocol = "ALL"
        state.filter_ip = None
        state.filter_port = None
        state.filter_mode = None


def replay_pcap(path, verbose=False):
    pcap_path = Path(path)
    if not pcap_path.exists():
        raise FileNotFoundError(f"PCAP не найден: {pcap_path}")

    _reset_analysis()

    state.capture_mode = "PCAP_REPLAY"
    state.capture_status = "REPLAYING"
    state.capture_error = None
    state.replay_path = str(pcap_path.resolve())
    state.capture_started_at = None
    state.capture_interface_name = "PCAP replay"
    state.local_interface_ip = None
    state.suppress_packet_print = not verbose

    print("\n" + "=" * 70)
    print("                    PCAP REPLAY")
    print("=" * 70)
    print(f"Файл: {pcap_path.resolve()}")
    print("Режим: offline analysis")
    print("=" * 70)

    count = 0

    reader = None
    try:
        reader = PcapReader(str(pcap_path))
        for packet in reader:
            analyze_packet(packet)
            count += 1

            if count % 1000 == 0:
                print(f"Обработано пакетов: {count}")
    except Exception as error:
        state.capture_status = "ERROR"
        state.capture_error = str(error)
        raise
    finally:
        try:
            if reader is not None:
                reader.close()
        except Exception:
            pass
        state.suppress_packet_print = False
        if state.capture_status != "ERROR":
            state.capture_status = "IDLE"

    print(f"\nPCAP replay завершён. Пакетов обработано: {count}")
    return count
