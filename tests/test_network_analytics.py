import unittest

try:
    from scapy.layers.inet import IP, TCP, UDP
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False

import state
import network_analytics


@unittest.skipUnless(SCAPY_AVAILABLE, "Scapy is required")
class NetworkAnalyticsTests(unittest.TestCase):
    def setUp(self):
        state.reset_runtime()

    def test_packet_size_and_direction_metrics(self):
        packet = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=443)
        network_analytics.record_packet(packet, direction="TX")
        snapshot = network_analytics.snapshot()
        self.assertEqual(snapshot["direction_packets"][0], ("TX", 1))
        self.assertEqual(sum(count for _, count in snapshot["packet_size_distribution"]), 1)

    def test_flow_recording_and_churn(self):
        flow = {
            "flow_id": "abc123",
            "protocol": "TCP",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 1234,
            "dst_port": 443,
            "start_time": 100.0,
        }
        network_analytics.record_flow(flow)
        network_analytics.record_flow(flow)
        snapshot = network_analytics.snapshot()
        self.assertEqual(dict(snapshot["new_flows"])["TCP"], 1)
        self.assertGreaterEqual(snapshot["connection_churn_per_minute"], 0)

    def test_entropy_is_non_negative(self):
        packet = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1, dport=53)
        network_analytics.record_packet(packet, direction="TX")
        snapshot = network_analytics.snapshot()
        self.assertGreaterEqual(snapshot["entropy"]["protocol"], 0.0)


if __name__ == "__main__":
    unittest.main()
