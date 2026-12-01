import unittest

import investigation_lifecycle


class InvestigationLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.events = [{
            "event_id": "evt-1",
            "detection_id": "det-1",
            "severity": "HIGH",
            "timestamp": "2026-10-04T00:00:01Z",
        }, {
            "event_id": "evt-2",
            "detection_id": "det-2",
            "severity": "MEDIUM",
            "timestamp": "2026-10-04T00:00:02Z",
        }]
        self.detections = [{
            "detection_id": "det-1",
            "event_id": "evt-1",
            "rule_id": "RULE-1",
            "severity": "HIGH",
        }, {
            "detection_id": "det-2",
            "event_id": "evt-2",
            "rule_id": "RULE-2",
            "severity": "MEDIUM",
        }]
        self.alerts = [{
            "alert_id": "alert-1",
            "related_event_ids": ["evt-1"],
            "severity": "HIGH",
        }, {
            "alert_id": "alert-2",
            "related_event_ids": ["evt-2"],
            "severity": "MEDIUM",
        }]
        self.incidents = [{
            "incident_id": "inc-1",
            "alert_ids": ["alert-1", "alert-2"],
            "severity": "HIGH",
            "status": "OPEN",
        }]
        self.cases = [{
            "case_id": "CASE-1",
            "incident_id": "inc-1",
            "priority": "HIGH",
            "title": "Test investigation",
            "evidence": [{
                "evidence_id": "EVD-1",
                "case_id": "CASE-1",
                "kind": "flow",
                "ref_id": "flow-1",
                "label": "Observed flow",
            }],
        }]

    def build(self, object_type, object_id):
        return investigation_lifecycle.build_lifecycle(
            object_type=object_type,
            object_id=object_id,
            events=self.events,
            detections=self.detections,
            alerts=self.alerts,
            incidents=self.incidents,
            cases=self.cases,
        )

    def test_event_resolves_full_lifecycle(self):
        result = self.build("event", "evt-1")
        self.assertEqual(result["completeness"], "COMPLETE")
        ids = {x["canonical_id"] for x in result["chain"]}
        self.assertTrue({
            "event:evt-1", "detection:det-1", "alert:alert-1",
            "incident:inc-1", "case:CASE-1", "evidence:EVD-1",
        }.issubset(ids))
        relations = {(x["source"], x["target"], x["relation"]) for x in result["relations"]}
        self.assertIn(("incident:inc-1", "case:CASE-1", "INCIDENT_CASE"), relations)
        self.assertIn(("case:CASE-1", "evidence:EVD-1", "CASE_EVIDENCE"), relations)

    def test_incident_keeps_all_alerts_and_events(self):
        result = self.build("incident", "inc-1")
        ids = {x["canonical_id"] for x in result["chain"]}
        self.assertIn("alert:alert-1", ids)
        self.assertIn("alert:alert-2", ids)
        self.assertIn("event:evt-2", ids)
        self.assertIn("detection:det-2", ids)

    def test_missing_relation_is_explicit(self):
        broken = list(self.cases)
        broken[0] = dict(broken[0], incident_id="missing")
        result = investigation_lifecycle.build_lifecycle(
            object_type="case", object_id="CASE-1",
            events=self.events, detections=self.detections,
            alerts=self.alerts, incidents=self.incidents, cases=broken,
        )
        self.assertEqual(result["completeness"], "PARTIAL")
        codes = {x["code"] for x in result["warnings"]}
        self.assertIn("MISSING_INCIDENT", codes)


if __name__ == "__main__":
    unittest.main()
