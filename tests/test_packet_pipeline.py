from scapy.all import IP, TCP

import packet_analyzer
import state


def test_pipeline_stage_failure_does_not_escape(monkeypatch):
    calls = []

    def broken(_packet):
        raise RuntimeError("stage failed")

    monkeypatch.setattr(packet_analyzer.baseline, "record_packet", broken)
    monkeypatch.setattr(packet_analyzer.timeline, "record_packet", lambda packet: calls.append("timeline"))
    monkeypatch.setattr(packet_analyzer.arp_analyzer, "analyze_packet", lambda packet: calls.append("arp"))
    monkeypatch.setattr(packet_analyzer.ipv6_analyzer, "analyze_packet", lambda packet: calls.append("ipv6"))
    monkeypatch.setattr(packet_analyzer.application_analyzer, "analyze_packet", lambda packet: calls.append("application"))
    monkeypatch.setattr(packet_analyzer.tls_analyzer, "analyze_packet", lambda packet: calls.append("tls"))
    monkeypatch.setattr(packet_analyzer.security_analyzer, "analyze_packet", lambda packet: calls.append("security"))
    monkeypatch.setattr(packet_analyzer.pcap_writer, "write", lambda packet: calls.append("pcap"))

    state.reset_runtime()
    state.local_interface_ip = "10.0.0.1"
    state.suppress_packet_print = True

    packet_analyzer.analyze_packet(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=50000, dport=443))

    assert calls == ["timeline", "arp", "ipv6", "application", "tls", "security", "pcap"]
    assert state.analysis_errors["baseline"] == 1
