import unittest

import alert_manager
import incident_manager
import investigation_engine
import soc_dashboard
import state
from core.contracts import PLATFORM_VERSION, platform_snapshot
from security_events import add_event, create_event


class IntegrityV4892Tests(unittest.TestCase):
    def setUp(self):
        state.reset_runtime()
        alert_manager.reset()
        incident_manager.reset()

    def test_version_contract_is_current(self):
        self.assertEqual(PLATFORM_VERSION, "48.9.38")
        self.assertEqual(platform_snapshot()["version"], PLATFORM_VERSION)

    def test_idle_state_does_not_claim_live_capture(self):
        snapshot = soc_dashboard.snapshot()
        self.assertEqual(snapshot["capture_mode"], "IDLE")
        self.assertEqual(snapshot["capture_status"], "IDLE")
        self.assertFalse(snapshot["capture_active"])

    def test_alert_keeps_exact_event_relation_separate_from_deduplication(self):
        event = create_event(
            "TEST_LINK",
            "LOW",
            "relationship test",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            destination_port=443,
        )
        add_event(event)
        alert = next(iter(state.alerts.values()))
        self.assertEqual(alert.related_event_id, event.event_id)
        self.assertIn(event.event_id, alert.related_event_ids)
        self.assertTrue(alert.deduplication_key)
        self.assertNotEqual(alert.related_event_id, alert.deduplication_key)

    def test_incident_resolves_event_by_event_id(self):
        event = create_event(
            "TEST_INCIDENT_LINK",
            "MEDIUM",
            "exact relationship test",
            source_ip="10.0.0.3",
            destination_ip="10.0.0.4",
        )
        add_event(event)
        alert = next(iter(state.alerts.values()))
        incident = incident_manager.ingest_alert(alert)
        result = investigation_engine.build_incident(incident.incident_id)
        self.assertEqual([row["event_id"] for row in result["events"]], [event.event_id])


if __name__ == "__main__":
    unittest.main()
