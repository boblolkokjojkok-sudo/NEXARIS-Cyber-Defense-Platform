import json
import tempfile
import unittest
from pathlib import Path

import config_manager
import privacy
import performance_monitor
import audit_log


class V38PlatformTests(unittest.TestCase):
    def test_config_v8_defaults(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "config.json"
            path.write_text('{"config_version": 1}', encoding="utf-8")
            cfg = config_manager.load_config(path)
            self.assertEqual(cfg["config_version"], 13)
            self.assertIn("performance", cfg)
            self.assertIn("api", cfg)
            self.assertFalse(cfg["integrations"]["webhook"]["enabled"])

    def test_privacy_redacts_sensitive_fields(self):
        value = privacy.sanitize({"token": "secret", "payload": "bytes", "nested": {"password": "x"}})
        self.assertEqual(value["token"], "REDACTED")
        self.assertEqual(value["payload"], "NOT_STORED")
        self.assertEqual(value["nested"]["password"], "REDACTED")

    def test_performance_snapshot_is_bounded(self):
        performance_monitor.reset()
        for _ in range(10):
            started = performance_monitor.packet_started()
            performance_monitor.packet_finished(started)
        snap = performance_monitor.snapshot()
        self.assertEqual(snap["packets_analyzed"], 10)
        self.assertLessEqual(len(snap["stages"]), 100)
        self.assertGreaterEqual(snap["recent_latency_p95_ms"], 0)

    def test_audit_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "audit.jsonl"
            audit_log.configure(path)
            audit_log.record("test_action", details={"ok": True})
            rows = audit_log.recent(10)
            self.assertEqual(rows[-1]["action"], "test_action")
            self.assertTrue(rows[-1]["details"]["ok"])


if __name__ == "__main__":
    unittest.main()

class V38ApiTests(unittest.TestCase):
    def test_api_read_only_endpoints(self):
        import api_server
        api_server.start("127.0.0.1", 0)
        try:
            self.assertTrue(api_server.running())
            self.assertIsInstance(api_server._payload("/api/v1/session"), dict)
            self.assertIsNotNone(api_server._payload("/api/v1/dashboard"))
            self.assertIsNotNone(api_server._payload("/api/v1/topology"))
            self.assertIsNotNone(api_server._payload("/api/v1/rules"))
            self.assertIsNotNone(api_server._payload("/api/v1/features"))
            self.assertIsNotNone(api_server._payload("/api/v1/session-compare"))
            self.assertIsNotNone(api_server._payload("/api/v1/server-compare"))
            self.assertIsNone(api_server._payload("/api/v1/unknown"))
        finally:
            api_server.stop()
