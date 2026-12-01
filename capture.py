from scapy.all import AsyncSniffer
import ctypes
import msvcrt
import threading
import time
from datetime import datetime
import state

from filters import choose_filter, show_filter, build_bpf_filter
from interfaces import (
    get_interface_ip,
    get_interface_ipv6,
    get_interface_mac,
    get_interface_name,
)
from packet_analyzer import analyze_packet
from statistics import statistics_monitor, show_statistics
from pcap_writer import toggle as toggle_pcap, stop as stop_pcap
from report import save_report
from exports import save_exports
import baseline
import server_monitor
import behavior_baseline
import process_monitor
import process_intelligence
import host_intelligence
import alert_manager
import incident_manager
import performance_monitor
import audit_log
import flow_engine
import packet_pipeline

timeline = __import__("timeline")
security_analyzer = __import__("security_analyzer")
arp_analyzer = __import__("arp_analyzer")
event_correlation = __import__("event_correlation")


# Ctrl+C в Windows
HANDLER_FUNC = ctypes.WINFUNCTYPE(
    ctypes.c_bool,
    ctypes.c_uint
)


def console_handler(ctrl_type):
    if ctrl_type == 0:
        state.running = False
        return True
    return False


def keyboard_monitor():
    while state.running:
        try:
            if msvcrt.kbhit():
                key = msvcrt.getch()

                # Ctrl+X
                if key == b"\x18":
                    state.change_filter = True

                # Ctrl+T
                elif key == b"\x14":
                    with state.stats_lock:
                        state.time_wait_cleanup = not state.time_wait_cleanup
                        cleanup_state = state.time_wait_cleanup

                    if cleanup_state:
                        print(
                            "\nTIME_WAIT cleanup: ON "
                            f"({state.TIME_WAIT_TIMEOUT} сек.)"
                        )
                    else:
                        print("\nTIME_WAIT cleanup: OFF")

                # Ctrl+P
                elif key == b"\x10":
                    toggle_pcap()

                # Ctrl+S
                elif key == b"\x13":
                    try:
                        save_report()
                    except Exception as error:
                        print(f"\nОшибка сохранения отчёта: {error}")

                # Ctrl+E
                elif key == b"\x05":
                    try:
                        save_exports()
                    except Exception as error:
                        print(f"\nОшибка JSON/CSV экспорта: {error}")

                # Ctrl+D — SOC dashboard
                elif key == b"\x04":
                    try:
                        import soc_dashboard
                        soc_dashboard.show()
                    except Exception as error:
                        print(f"\nОшибка dashboard: {error}")

                # Ctrl+M — observed network map
                elif key == b"\x0d":
                    try:
                        import network_map
                        data = network_map.snapshot()
                        print(f"\nNETWORK MAP: {len(data['nodes'])} nodes, {len(data['edges'])} edges")
                        for edge in data["edges"][:20]:
                            print(f"  {edge['src']} -> {edge['dst']} | {edge['protocol']} | {edge['packets']} packets")
                    except Exception as error:
                        print(f"\nОшибка network map: {error}")

                # Ctrl+R — incident investigation index
                elif key == b"\x12":
                    try:
                        import investigation_engine
                        print("\nINCIDENT INVESTIGATION INDEX")
                        for incident in investigation_engine.list_incidents(limit=20):
                            print(f"  {incident['incident_id']} | {incident['status']} | {incident['risk_label']} {incident['risk_score']}/100 | {incident['title']}")
                    except Exception as error:
                        print(f"\nОшибка investigation: {error}")

                # Ctrl+H — analyzer health / performance
                elif key == b"\x08":
                    try:
                        import analyzer_health
                        print("\nANALYZER HEALTH")
                        print(analyzer_health.snapshot())
                        print("PERFORMANCE")
                        print(performance_monitor.snapshot())
                    except Exception as error:
                        print(f"\nОшибка health: {error}")

                # Ctrl+I — evidence pack
                elif key == b"\x09":
                    try:
                        import evidence_pack
                        print(f"\nEvidence pack: {evidence_pack.create()}")
                    except Exception as error:
                        print(f"\nОшибка evidence pack: {error}")

            time.sleep(0.05)

        except Exception:
            break


def _reset_for_new_capture(interface):
    performance_monitor.reset()
    try:
        import config_manager
        cfg = config_manager.load_config()
        audit_cfg = cfg.get("audit", {})
        if audit_cfg.get("enabled", True):
            audit_log.configure(audit_cfg.get("path", "network_analyzer_audit.jsonl"))
            audit_log.record("capture_reset", details={"interface": get_interface_name(interface)})
    except Exception:
        pass
    try:
        import packet_store
        packet_store.reset()
    except Exception:
        pass
    state.reset_runtime()
    baseline.reset()
    timeline.reset()
    security_analyzer.reset()
    arp_analyzer.reset()
    event_correlation.reset()
    try:
        from security import detection_pipeline
        detection_pipeline.reset()
    except Exception:
        pass
    server_monitor.reset()
    behavior_baseline.reset()
    process_monitor.reset()
    process_intelligence.reset()
    host_intelligence.reset()
    alert_manager.reset()
    incident_manager.reset()

    state.running = True
    state.change_filter = False
    state.capture_mode = "LIVE"
    state.capture_status = "STARTING"
    state.capture_error = None
    state.local_interface_ip = get_interface_ip(interface)
    state.local_interface_ipv6 = get_interface_ipv6(interface)
    state.capture_started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        state.capture_interface_name = get_interface_name(interface)
    except Exception:
        state.capture_interface_name = None


def start_analyzer(interface, interactive=True, bpf_filter=None):
    """Run one capture session.

    interactive=True preserves the legacy console workflow. The desktop
    Workbench uses interactive=False so capture lives inside the existing
    NEXARIS process instead of spawning another Workbench instance.
    """
    _reset_for_new_capture(interface)

    if not interactive:
        # Desktop mode starts from a predictable, non-blocking filter state.
        with state.filter_lock:
            state.filter_protocol = "ALL"
            state.filter_ip = None
            state.filter_port = None
            state.filter_mode = None

    print("\n")
    print("=" * 70)
    print("                PYTHON NETWORK SECURITY ANALYZER")
    print("=" * 70)

    print(f"Интерфейс: {get_interface_name(interface)}")
    print(f"IPv4:      {get_interface_ip(interface)}")
    print(f"IPv6:      {get_interface_ipv6(interface) or 'нет'}")
    print(f"MAC:       {get_interface_mac(interface)}")

    try:
        database.start_session()
    except Exception:
        pass

    try:
        import api_server
        if state.api_enabled:
            api_server.start(state.api_host, state.api_port)
            print(f"Local API: http://{state.api_host}:{state.api_port}/api/v1/dashboard")
    except Exception as error:
        print(f"API не запущен: {error}")

    try:
        print(f"NPF:       {interface.name}")
    except Exception:
        pass

    print()
    show_filter()

    print("\nАнализатор запущен.")
    print("Ctrl+X — изменить фильтр.")
    print("Ctrl+T — TIME_WAIT cleanup ON/OFF.")
    print("Ctrl+P — PCAP ON/OFF.")
    print("Ctrl+S — сохранить TXT отчёт.")
    print("Ctrl+E — JSON + CSV экспорт.")
    print("Ctrl+D — SOC dashboard.")
    print("Ctrl+M — network map.")
    print("Ctrl+R — incident investigation index.")
    print("Ctrl+I — evidence pack.")
    print("Ctrl+H — analyzer health + performance.")
    print("Ctrl+C — остановить.")
    print("=" * 70)
    print()

    monitor_thread = threading.Thread(
        target=statistics_monitor,
        daemon=True
    )
    monitor_thread.start()

    keyboard_thread = None
    if interactive:
        keyboard_thread = threading.Thread(
            target=keyboard_monitor,
            daemon=True
        )
        keyboard_thread.start()

    pipeline = packet_pipeline.PacketPipeline(state.pipeline_queue_maxsize, state.pipeline_workers) if state.pipeline_fast_path else None
    gc_stop = threading.Event()

    def flow_gc_worker():
        while not gc_stop.wait(max(1, state.flow_gc_interval)):
            if not state.flow_gc_enabled:
                continue
            try:
                flow_engine.cleanup_stale(state.flow_idle_timeout, state.flow_gc_max_remove)
            except Exception as error:
                state.analysis_errors["flow_gc"] += 1
                state.analysis_last_errors["flow_gc"] = str(error)

    gc_thread = threading.Thread(target=flow_gc_worker, name="flow-gc", daemon=True)
    gc_thread.start()
    if pipeline is not None:
        pipeline.start()

    sniffer = None

    try:
        while state.running:
            if not state.running:
                break

            if state.change_filter:
                state.change_filter = False

                if not interactive:
                    # Desktop capture has no console filter prompt.
                    state.change_filter = False
                    continue

                print("\n")
                print("=" * 55)
                print("             ПАУЗА ЗАХВАТА")
                print("=" * 55)
                print("Захват временно остановлен.")
                print("Выбери новый фильтр.")

                if sniffer is not None:
                    try:
                        sniffer.stop()
                    except Exception:
                        pass
                    sniffer = None

                show_filter()
                choose_filter()

                if not state.running:
                    break

                print("\nНовый фильтр установлен:")
                show_filter()
                print("\nЗахват продолжается...")
                print("Ctrl+X — изменить фильтр.")
                print("Ctrl+T — TIME_WAIT cleanup ON/OFF.")
                print("Ctrl+P — PCAP ON/OFF.")
                print("Ctrl+S — сохранить TXT отчёт.")
                print("Ctrl+E — JSON + CSV экспорт.")
                print("Ctrl+C — остановить.\n")
                continue

            if sniffer is None:
                if not state.running:
                    break

                print("\nЗахват трафика...")
                bpf = bpf_filter if bpf_filter is not None else build_bpf_filter()
                callback = pipeline.submit if pipeline is not None else analyze_packet
                sniffer = AsyncSniffer(
                    iface=interface,
                    prn=callback,
                    filter=bpf,
                    store=False
                )
                sniffer.start()
                state.capture_status = "CAPTURING"
                state.capture_error = None

            time.sleep(0.1)

    except KeyboardInterrupt:
        state.running = False
        print("\nАнализатор остановлен.")

    except Exception as error:
        state.running = False
        state.capture_status = "ERROR"
        state.capture_error = str(error)
        print("\nОшибка захвата пакетов:")
        print(error)

    finally:
        state.running = False

        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:
                pass
            sniffer = None

        stop_pcap()
        gc_stop.set()
        if gc_thread.is_alive():
            gc_thread.join(timeout=1)
        if pipeline is not None:
            pipeline.stop(drain=True, timeout=5)

        # Legacy CLI capture owns the API lifetime. The WPF desktop host does
        # not: keeping the API alive is required so the UI can read the final
        # CAPTURING/ERROR/IDLE state and the capture error after the worker
        # exits.
        if interactive or not getattr(state, "api_persistent", False):
            try:
                import api_server
                api_server.stop()
            except Exception:
                pass

        try:
            audit_log.record("capture_stopped", details={"packets": state.packet_count, "bytes": state.total_bytes})
        except Exception:
            pass

        try:
            database.save_session()
        except Exception:
            pass
        try:
            database.stop_writer(timeout=5)
        except Exception:
            pass

        if monitor_thread.is_alive():
            monitor_thread.join(timeout=1)

        if keyboard_thread is not None and keyboard_thread.is_alive():
            keyboard_thread.join(timeout=1)

        if state.capture_status != "ERROR":
            state.capture_status = "IDLE"

        print("\nАнализатор завершён.")
        show_statistics()


handler = HANDLER_FUNC(console_handler)

ctypes.windll.kernel32.SetConsoleCtrlHandler(
    handler,
    True
)
