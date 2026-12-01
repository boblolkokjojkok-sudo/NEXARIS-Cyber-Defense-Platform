import unittest
from types import SimpleNamespace
import risk_engine
import state
import alert_manager
import incident_manager
from security_events import create_event, add_event


class RiskEngineTests(unittest.TestCase):
    def setUp(self):
        risk_engine.reset()

    def test_severity_and_factors(self):
        event = SimpleNamespace(
            severity="HIGH",
            event_type="Correlated network anomaly",
            occurrences=4,
            evidence=["a", "b"],
            source_ip="192.0.2.1",
            destination_ip="198.51.100.1",
        )
        score, factors = risk_engine.score_event(event)
        self.assertGreaterEqual(score, 70)
        self.assertLessEqual(score, 100)
        self.assertIn("category=CORRELATED", factors)

    def test_repeated_observation_raises_priority(self):
        base = SimpleNamespace(severity="MEDIUM", event_type="DNS anomaly", occurrences=1, evidence=[], source_ip=None, destination_ip=None)
        repeated = SimpleNamespace(severity="MEDIUM", event_type="DNS anomaly", occurrences=8, evidence=[], source_ip=None, destination_ip=None)
        self.assertGreater(risk_engine.score_event(repeated)[0], risk_engine.score_event(base)[0])

    def test_event_to_alert_to_incident_keeps_risk(self):
        state.reset_runtime()
        alert_manager.reset()
        incident_manager.reset()
        event = create_event("Correlated network anomaly", "HIGH", "correlated observation", source_ip="10.0.0.1", destination_ip="10.0.0.2", evidence=["indicator-a", "indicator-b"])
        added = add_event(event)
        self.assertTrue(added)
        alerts = alert_manager.snapshot()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["risk_score"], event.risk_score)
        incidents = incident_manager.snapshot()
        self.assertEqual(len(incidents), 1)

    def test_enrich_is_not_attack_verdict(self):
        event = SimpleNamespace(severity="LOW", event_type="NEW_SERVER_CLIENT", occurrences=1, evidence=[], source_ip=None, destination_ip=None)
        risk_engine.enrich(event)
        self.assertTrue(hasattr(event, "risk_score"))
        self.assertIn(event.risk_label, {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"})


if __name__ == "__main__":
    unittest.main()
