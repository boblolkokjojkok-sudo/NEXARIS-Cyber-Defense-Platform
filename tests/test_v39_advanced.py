import tempfile
import unittest

import config_manager
import feature_pipeline
import network_topology
import rule_engine
import server_monitor
import session_compare
import state


class V39AdvancedTests(unittest.TestCase):
    def setUp(self):
        state.reset_runtime()
        server_monitor.reset()
        rule_engine.reset()
        feature_pipeline.reset()

    def test_rule_engine_matches_tcp_reliability(self):
        flow = {
            "flow_id": "f1", "protocol": "TCP", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
            "dst_port": 443, "retransmissions": 4, "duplicate_acks": 0,
        }
        matches = rule_engine.evaluate(flow, cooldown_seconds=0)
        self.assertTrue(any(x["rule_id"] == "RULE_RELIABILITY_INDICATOR" for x in matches))

    def test_rule_engine_cooldown_is_bounded(self):
        flow = {"flow_id": "f1", "protocol": "TCP", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443, "new_flow": True, "external": True}
        first = rule_engine.evaluate(flow, cooldown_seconds=300)
        second = rule_engine.evaluate(flow, cooldown_seconds=300)
        self.assertGreaterEqual(len(first), 1)
        self.assertEqual(second, [])
        self.assertLessEqual(len(rule_engine.recent(100)), 100)

    def test_feature_pipeline_produces_metadata_features(self):
        row = feature_pipeline.record({"flow_id": "f", "protocol": "TCP", "packets": 10, "bytes": 1000, "duration": 2, "tx_packets": 6, "rx_packets": 4, "retransmissions": 1, "duplicate_acks": 2, "handshake_complete": True})
        self.assertEqual(row["packets_per_second"], 5.0)
        self.assertEqual(row["avg_packet_size"], 100.0)
        self.assertTrue(row["handshake_complete"])

    def test_topology_uses_only_observed_flows(self):
        with state.stats_lock:
            state.flows["x"] = {"flow_id": "x", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "TCP", "packets": 3, "bytes": 300, "last_seen": 2}
        topo = network_topology.snapshot()
        self.assertEqual({n["ip"] for n in topo["nodes"]}, {"10.0.0.1", "10.0.0.2"})
        self.assertEqual(topo["edges"][0]["packets"], 3)

    def test_server_profile_comparison_is_observation_only(self):
        server_monitor.add_profile({"server_id": "srv", "name": "test", "ips": ["10.0.0.10"], "ports": [443], "protocols": ["TCP"]})
        server_monitor.observe_flow({"src_ip": "10.0.0.20", "src_port": 50000, "dst_ip": "10.0.0.10", "dst_port": 443, "protocol": "TCP", "packets": 1, "bytes": 100})
        result = server_monitor.compare_profile("srv")
        self.assertTrue(result["available"])
        self.assertEqual(result["configured"]["ports"], [443])
        self.assertIn("TCP", result["observed"]["protocols"][0])

    def test_session_compare_without_history_is_explicit(self):
        with tempfile.TemporaryDirectory() as td:
            state.database_path = td + "/n.db"
            state.database_enabled = True
            result = session_compare.compare_current()
            self.assertFalse(result["available"])
            self.assertEqual(result["reason"], "NO_COMPARABLE_SESSION")

    def test_config_contains_v39_blocks(self):
        cfg = config_manager.load_config("/definitely/not/a/real/config.json")
        self.assertEqual(cfg["config_version"], 13)
        self.assertIn("detection_rules", cfg)
        self.assertIn("topology", cfg)
        self.assertIn("feature_pipeline", cfg)


if __name__ == "__main__":
    unittest.main()
