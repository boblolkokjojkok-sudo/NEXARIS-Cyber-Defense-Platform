import unittest

import state
import alert_manager
import incident_manager
import correlation_engine
from security_events import create_event, add_event


class AdvancedCorrelationTests(unittest.TestCase):
    def setUp(self):
        state.reset_runtime()
        alert_manager.reset()
        incident_manager.reset()
        correlation_engine.reset()

    def tearDown(self):
        state.reset_runtime()
        alert_manager.reset()
        incident_manager.reset()
        correlation_engine.reset()

    def test_distinct_categories_create_correlation(self):
        add_event(create_event(
            "Possible TCP SYN scan", "LOW", "tcp observation",
            source_ip="10.0.0.1", destination_ip="10.0.0.2", evidence=["syn"]
        ))
        add_event(create_event(
            "BEHAVIOR_NEW_VALUE", "LOW", "behavior observation",
            source_ip="10.0.0.1", destination_ip="10.0.0.2", evidence=["new-port"]
        ))
        self.assertTrue(correlation_engine.correlate(force=True))
        correlated = [e for e in state.security_events if e.event_type == "Correlated network anomaly"]
        self.assertEqual(len(correlated), 1)
        self.assertTrue(correlated[0].correlation_id)
        self.assertGreaterEqual(correlated[0].indicator_count, 2)
        self.assertGreaterEqual(len(correlated[0].indicator_categories), 2)

        alerts = alert_manager.snapshot()
        incidents = incident_manager.snapshot()
        corr_alerts = [a for a in alerts if a.get("correlation_id")]
        corr_incidents = [i for i in incidents if i.get("correlation_ids")]
        self.assertEqual(len(corr_alerts), 1)
        self.assertEqual(len(corr_incidents), 1)

    def test_same_type_does_not_correlate(self):
        add_event(create_event("Possible TCP SYN scan", "LOW", "one", source_ip="10.0.0.1", destination_ip="10.0.0.2"))
        add_event(create_event("Possible TCP SYN scan", "LOW", "two", source_ip="10.0.0.1", destination_ip="10.0.0.2"))
        self.assertFalse(correlation_engine.correlate(force=True))

    def test_cooldown_prevents_duplicate_group(self):
        add_event(create_event("Possible TCP SYN scan", "LOW", "one", source_ip="10.0.0.1", destination_ip="10.0.0.2"))
        add_event(create_event("BEHAVIOR_NEW_VALUE", "LOW", "two", source_ip="10.0.0.1", destination_ip="10.0.0.2"))
        self.assertTrue(correlation_engine.correlate(force=True))
        self.assertFalse(correlation_engine.correlate(force=True))


if __name__ == "__main__":
    unittest.main()
