import argparse
import json

from interfaces import choose_interface
from filters import choose_filter
from capture import start_analyzer
from pcap_replay import replay_pcap
from statistics import show_statistics
import server_monitor


def parse_args():
    parser = argparse.ArgumentParser(
        description="Python Network Security Analyzer"
    )
    parser.add_argument(
        "--pcap",
        help="разобрать существующий PCAP вместо live capture"
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="показывать каждый пакет при PCAP replay"
    )
    parser.add_argument("--server-profile", help="JSON-файл с одним server profile")
    parser.add_argument("--incident", help="показать расследование по Incident ID и завершить")
    parser.add_argument("--evidence", help="создать evidence pack для Incident ID")
    parser.add_argument("--api", action="store_true", help="запустить локальный read-only HTTP API во время live capture")
    parser.add_argument("--api-host", help="API host (по умолчанию 127.0.0.1)")
    parser.add_argument("--api-port", type=int, help="API port (по умолчанию 8765)")
    parser.add_argument("--compare-session", help="сравнить текущую сессию с указанной исторической сессией")
    parser.add_argument("--compare-pcap", nargs=2, metavar=("PCAP_A", "PCAP_B"), help="сравнить два PCAP по metadata")
    parser.add_argument("--topology", action="store_true", help="показать наблюдаемую topology и завершить")
    parser.add_argument("--server-drift", action="store_true", help="показать server profile drift и завершить")
    parser.add_argument("--playbooks", action="store_true", help="показать defensive investigation playbooks и завершить")
    parser.add_argument("--sensors", action="store_true", help="показать зарегистрированные local sensor identities и завершить")
    parser.add_argument("--soc", action="store_true", help="запустить только local Web SOC API")
    parser.add_argument("--all", action="store_true", help="запустить анализатор трафика и Web SOC вместе")
    parser.add_argument("--sni", action="store_true", help="показать passive TLS SNI intelligence и завершить")
    parser.add_argument("--event-intelligence", action="store_true", help="показать event intelligence и завершить")
    parser.add_argument("--workbench", action="store_true", help="запустить desktop Cyber Security Workbench")
    return parser.parse_args()


def main():
    args = parse_args()

    server_monitor.load_profiles()

    import state
    import config_manager
    cfg = config_manager.load_config()
    api_cfg = cfg.get("api", {})
    if args.api:
        state.api_enabled = True
    if args.api_host:
        state.api_host = args.api_host
    else:
        state.api_host = str(api_cfg.get("host", state.api_host))
    if args.api_port:
        state.api_port = args.api_port
    else:
        state.api_port = int(api_cfg.get("port", state.api_port))

    if args.compare_session:
        import session_compare
        print(json.dumps(session_compare.compare_current(args.compare_session), ensure_ascii=False, indent=2, default=str))
        return
    if args.compare_pcap:
        import pcap_compare
        print(json.dumps(pcap_compare.compare(args.compare_pcap[0], args.compare_pcap[1]), ensure_ascii=False, indent=2, default=str))
        return
    if args.topology:
        import network_topology
        print(json.dumps(network_topology.snapshot(), ensure_ascii=False, indent=2, default=str))
        return
    if args.server_drift:
        print(json.dumps(server_monitor.drift_all(), ensure_ascii=False, indent=2, default=str))
        return
    if args.playbooks:
        import detection_playbooks
        print(json.dumps(detection_playbooks.all_playbooks(), ensure_ascii=False, indent=2, default=str))
        return
    if args.sensors:
        import sensor_registry
        print(json.dumps(sensor_registry.snapshot(), ensure_ascii=False, indent=2, default=str))
        return
    if args.sni:
        import sni_intelligence
        print(json.dumps(sni_intelligence.snapshot(), ensure_ascii=False, indent=2, default=str))
        return
    if args.event_intelligence:
        import event_intelligence
        print(json.dumps(event_intelligence.snapshot(), ensure_ascii=False, indent=2, default=str))
        return
    if args.workbench:
        import workbench_app
        raise SystemExit(workbench_app.run())
    if args.soc:
        import api_server
        import time
        # The desktop shell owns the API lifetime. Capture is controlled
        # separately through /api/v1/capture/start and /stop.
        state.api_enabled = True
        state.api_persistent = True
        state.running = False
        state.capture_status = "IDLE"
        state.capture_error = None
        api_server.start(state.api_host, state.api_port)
        print(f"Web SOC: http://{state.api_host}:{state.api_port}/api/v1/soc")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            api_server.stop()
        return
    if args.all:
        import api_server
        import webbrowser
        api_server.start(state.api_host, state.api_port)
        print(f"Web SOC: http://{state.api_host}:{state.api_port}/api/v1/soc")
        try:
            interface = choose_interface()
            if interface is None:
                api_server.stop()
                return
            choose_filter()
            start_analyzer(interface)
        finally:
            api_server.stop()
        return
    if args.incident or args.evidence:
        import investigation_engine
        import evidence_pack
        incident_id = args.incident or args.evidence
        case = investigation_engine.build_incident(incident_id)
        if not case:
            print(f"Incident не найден: {incident_id}")
            return
        print(json.dumps(case, ensure_ascii=False, indent=2, default=str))
        if args.evidence:
            print(f"Evidence pack: {evidence_pack.create(incident_id=incident_id)}")
        return
    if args.server_profile:
        from pathlib import Path
        profile = json.loads(Path(args.server_profile).read_text(encoding="utf-8"))
        server_monitor.add_profile(profile)
        server_monitor.save_profiles()

    if args.pcap:
        replay_pcap(args.pcap, verbose=args.verbose)
        show_statistics()
        return

    interface = choose_interface()

    if interface is None:
        return

    choose_filter()
    start_analyzer(interface)


if __name__ == "__main__":
    main()
