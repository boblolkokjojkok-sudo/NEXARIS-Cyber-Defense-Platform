import unittest
from unittest.mock import patch
import event_intelligence
import sni_intelligence

class V43Tests(unittest.TestCase):
    def test_sni_snapshot(self):
        flows=[{"tls_sni":"example.test","packets":4,"bytes":400,"dst_ip":"203.0.113.10","protocol":"TCP","start_time":10,"last_seen":12,"tls_fingerprint":"fp1"}]
        with patch.object(sni_intelligence.flow_engine, "snapshot", return_value=flows):
            with patch.object(sni_intelligence.state, "security_tls_sni", {"example.test":4}):
                rows=sni_intelligence.snapshot()
        self.assertEqual(rows[0]["sni"], "example.test")
        self.assertEqual(rows[0]["flows"], 1)
        self.assertEqual(rows[0]["destinations"][0][0], "203.0.113.10")

    def test_event_intelligence_shape(self):
        with patch.object(event_intelligence.state, "security_events", []), patch.object(event_intelligence.alert_manager, "snapshot", return_value=[]), patch.object(event_intelligence.incident_manager, "snapshot", return_value=[]):
            data=event_intelligence.snapshot()
        self.assertEqual(data["event_count"], 0)
        self.assertEqual(data["alert_count"], 0)
        self.assertIn("by_severity", data)

    def test_timeline_empty(self):
        with patch.object(event_intelligence.state, "security_events", []), patch.object(event_intelligence.alert_manager, "snapshot", return_value=[]):
            self.assertEqual(event_intelligence.timeline(), [])

if __name__ == "__main__": unittest.main()
