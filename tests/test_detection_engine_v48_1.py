import unittest

from security.context import build_flow_context
from security.anomalies import detect
from security.indicators import detect as detect_indicators
from core.contracts import platform_snapshot


class DetectionEngineV481Tests(unittest.TestCase):
    def test_platform_version(self):
        self.assertEqual(platform_snapshot()["version"], "48.9.38")

    def test_flow_context(self):
        data = build_flow_context({
            "src_ip": "192.168.0.10",
            "dst_ip": "8.8.8.8",
            "src_port": 50000,
            "dst_port": 443,
            "protocol": "TCP",
            "packets": 20,
            "bytes": 20000,
            "duration": 10,
        }, new_flow=True)
        self.assertTrue(data["external"])
        self.assertEqual(data["packet_rate"], 2.0)
        self.assertTrue(data["new_flow"])

    def test_retransmission_anomaly(self):
        findings = detect({
            "protocol": "TCP", "packets": 10, "bytes": 1000,
            "duration": 5, "retransmissions": 3, "duplicate_acks": 0,
            "byte_rate": 200, "packet_rate": 2,
        })
        self.assertTrue(any(x["rule_id"] == "ANOMALY_TCP_RETRANSMISSION" for x in findings))

    def test_legacy_service_indicator(self):
        findings = detect_indicators({
            "protocol": "TCP", "src_ip": "192.168.0.10",
            "dst_ip": "192.168.0.20", "src_port": 50000, "dst_port": 23,
        }, new_flow=True)
        self.assertTrue(any(x["rule_id"] == "INDICATOR_LEGACY_REMOTE_SERVICE" for x in findings))


if __name__ == "__main__":
    unittest.main()
