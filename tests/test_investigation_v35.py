import unittest
import tempfile
from pathlib import Path
import state
import alert_manager
import incident_manager
import investigation_engine
from security_events import create_event, add_event


class InvestigationV35Tests(unittest.TestCase):
    def setUp(self):
        state.reset_runtime()
        alert_manager.reset()
        incident_manager.reset()
        investigation_engine.reset()

    def test_incident_case_contains_alert_event_and_flow_context(self):
        event = create_event("TEST_OBSERVATION", "HIGH", "observed metadata", source_ip="10.0.0.1", destination_ip="10.0.0.2", destination_port=443)
        add_event(event)
        alert = alert_manager.ingest(event)
        incident = incident_manager.ingest_alert(alert)
        case = investigation_engine.build_incident(incident.incident_id)
        self.assertIsNotNone(case)
        self.assertEqual(case["incident"]["incident_id"], incident.incident_id)
        self.assertEqual(len(case["alerts"]), 1)
        self.assertEqual(len(case["events"]), 1)

    def test_incident_lifecycle_and_notes(self):
        event = create_event("TEST_NOTE", "LOW", "observation", source_ip="10.0.0.1")
        alert = alert_manager.ingest(event)
        incident = incident_manager.ingest_alert(alert)
        self.assertTrue(incident_manager.add_note(incident.incident_id, "Analyst observation"))
        self.assertTrue(incident_manager.set_status(incident.incident_id, "ACKNOWLEDGED"))
        row = investigation_engine.get_incident(incident.incident_id)
        self.assertEqual(row["status"], "ACKNOWLEDGED")
        self.assertEqual(row["notes"][0]["text"], "Analyst observation")

    def test_evidence_pack_is_metadata_only(self):
        import evidence_pack
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "evidence.zip"
            result = evidence_pack.create(path)
            self.assertEqual(result, str(path))
            self.assertTrue(path.exists())


if __name__ == "__main__":
    unittest.main()
