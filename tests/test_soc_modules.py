import json
import tempfile
import unittest
from pathlib import Path

import state
import config_manager
import server_monitor
import behavior_baseline
import alert_manager
import incident_manager
from security_events import create_event


class SocModuleTests(unittest.TestCase):
    def setUp(self):
        state.reset_runtime()
        server_monitor.reset()
        behavior_baseline.reset()
        alert_manager.reset()
        incident_manager.reset()

    def test_server_profile_matches_direction(self):
        server_monitor.add_profile({
            "server_id": "srv-test",
            "name": "test server",
            "ips": ["10.0.0.10"],
            "ports": [443],
            "protocols": ["TCP"],
            "direction": "INBOUND",
        })
        flow = {"src_ip": "10.0.0.20", "src_port": 50000, "dst_ip": "10.0.0.10", "dst_port": 443, "protocol": "TCP", "packets": 1, "bytes": 100}
        self.assertEqual(server_monitor.observe_flow(flow), ["srv-test"])

    def test_alert_and_incident_lifecycle(self):
        event = create_event("TEST_OBSERVATION", "LOW", "metadata observation", source_ip="10.0.0.20")
        alert = alert_manager.ingest(event)
        incident = incident_manager.ingest_alert(alert)
        self.assertEqual(alert.status, "NEW")
        self.assertEqual(incident.status, "OPEN")
        self.assertTrue(alert_manager.set_status(alert.alert_id, "ACKNOWLEDGED"))
        self.assertTrue(incident_manager.close(incident.incident_id))

    def test_config_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "config.json"
            cfg = config_manager.load_config(path)
            cfg["baseline"]["warmup_flows"] = 7
            config_manager.save_config(cfg, path)
            loaded = config_manager.load_config(path)
            self.assertEqual(loaded["baseline"]["warmup_flows"], 7)
            self.assertEqual(loaded["config_version"], 13)


if __name__ == "__main__":
    unittest.main()
