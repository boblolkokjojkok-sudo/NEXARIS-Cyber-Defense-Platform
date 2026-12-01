import unittest

import behavioral_intelligence


class BehavioralIntelligenceTests(unittest.TestCase):
    def setUp(self):
        behavioral_intelligence.reset()

    def flow(self, peer="10.0.0.2", port=443):
        return {
            "flow_id": "f1", "protocol": "TCP", "src_ip": "10.0.0.1",
            "src_port": 50000, "dst_ip": peer, "dst_port": port,
            "process_status": "UNKNOWN", "process_name": "UNKNOWN",
            "dns_domain": None, "tls_sni": None,
        }

    def test_profiles_and_buckets(self):
        f = self.flow()
        for i in range(12):
            behavioral_intelligence.inspect_packet(f, 100, is_new_flow=(i == 0), now=i * 60)
        data = behavioral_intelligence.snapshot()
        self.assertEqual(len(data["host"]), 2)
        self.assertEqual(data["host"][0]["baseline_buckets"], 12)

    def test_new_value_is_detected_after_warmup(self):
        f = self.flow()
        for i in range(11):
            behavioral_intelligence.inspect_packet(f, 100, is_new_flow=(i == 0), now=i * 60)
        behavioral_intelligence.inspect_packet(self.flow(peer="10.0.0.99"), 100, now=11 * 60)
        events = behavioral_intelligence.anomalies(20)
        self.assertTrue(any(e["event_type"] == "BEHAVIOR_NEW_VALUE" for e in events))

    def test_rate_anomaly(self):
        f = self.flow()
        for i in range(10):
            behavioral_intelligence.inspect_packet(f, 100, is_new_flow=(i == 0), now=i * 60)
        for _ in range(20):
            behavioral_intelligence.inspect_packet(f, 100, now=10 * 60)
        events = behavioral_intelligence.anomalies(20)
        self.assertTrue(any(e["event_type"] == "BEHAVIOR_RATE_ANOMALY" for e in events))


if __name__ == "__main__":
    unittest.main()
