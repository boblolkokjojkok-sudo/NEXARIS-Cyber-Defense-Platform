import unittest
from unittest import mock

from reports import lessons
from response import recovery


class RecoveryVerificationTests(unittest.TestCase):
    def test_unknown_action_raises(self):
        with mock.patch.object(recovery.approvals, "get", return_value=None):
            with self.assertRaises(ValueError):
                recovery.verify_action("missing")

    def test_not_executed_is_unknown(self):
        action = {"action_id": "a1", "action_type": "ISOLATE_HOST", "target": "10.0.0.5",
                  "status": "APPROVED", "executed_at": None}
        with mock.patch.object(recovery.approvals, "get", return_value=action):
            result = recovery.verify_action("a1")
        self.assertEqual(result["recovery_state"], recovery.UNKNOWN)
        self.assertEqual(result["observed"]["flows_total"], 0)

    def test_no_data_without_flows(self):
        action = {"action_id": "a1", "action_type": "BLOCK_INDICATOR", "target": "10.0.0.5",
                  "status": "EXECUTED", "executed_at": 100.0}
        with mock.patch.object(recovery.approvals, "get", return_value=action), \
             mock.patch.object(recovery.flow_engine, "snapshot", return_value=[]):
            result = recovery.verify_action("a1")
        self.assertEqual(result["recovery_state"], recovery.NO_DATA)

    def test_still_active_when_activity_after_execution(self):
        action = {"action_id": "a1", "action_type": "ISOLATE_HOST", "target": "10.0.0.5",
                  "status": "EXECUTED", "executed_at": 100.0}
        flows = [
            {"flow_id": "f1", "src_ip": "10.0.0.5", "dst_ip": "8.8.8.8", "last_seen": 90.0},
            {"flow_id": "f2", "src_ip": "10.0.0.5", "dst_ip": "1.1.1.1", "last_seen": 150.0},
        ]
        with mock.patch.object(recovery.approvals, "get", return_value=action), \
             mock.patch.object(recovery.flow_engine, "snapshot", return_value=flows):
            result = recovery.verify_action("a1")
        self.assertEqual(result["recovery_state"], recovery.STILL_ACTIVE)
        self.assertEqual(result["observed"]["flows_after_execution"], 1)

    def test_no_new_activity_when_all_before_execution(self):
        action = {"action_id": "a1", "action_type": "ISOLATE_HOST", "target": "10.0.0.5",
                  "status": "EXECUTED", "executed_at": 100.0}
        flows = [
            {"flow_id": "f1", "src_ip": "10.0.0.5", "dst_ip": "8.8.8.8", "last_seen": 90.0},
        ]
        with mock.patch.object(recovery.approvals, "get", return_value=action), \
             mock.patch.object(recovery.flow_engine, "snapshot", return_value=flows):
            result = recovery.verify_action("a1")
        self.assertEqual(result["recovery_state"], recovery.NO_NEW_ACTIVITY)
        self.assertEqual(result["observed"]["flows_after_execution"], 0)


class LessonsReportTests(unittest.TestCase):
    def _patch(self, *, history=None, cases=None, incidents=None, alerts=None, summary=None):
        return (
            mock.patch.object(lessons.detection_pipeline, "snapshot", return_value={"history": history or []}),
            mock.patch.object(lessons.case_manager, "snapshot", return_value=cases or []),
            mock.patch.object(lessons.incident_manager, "snapshot", return_value=incidents or []),
            mock.patch.object(lessons.alert_manager, "snapshot", return_value=alerts or []),
            mock.patch.object(lessons.approvals, "summary", return_value=summary or {"total": 0, "pending_approval": 0}),
        )

    def test_no_data(self):
        patches = self._patch()
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            report = lessons.build_lessons_report()
        self.assertEqual(report["report_type"], "LESSONS")
        self.assertTrue(report["read_only"])
        self.assertEqual(report["data_state"], "NO_DATA")
        self.assertTrue(any("No detection" in item for item in report["recommendations"]))

    def test_observed_signals_and_recommendations(self):
        history = [
            {"rule_id": "R1", "category": "rule"},
            {"rule_id": "R1", "category": "rule"},
            {"rule_id": "R2", "category": "anomaly"},
        ]
        cases = [
            {"status": "OPEN", "priority": "HIGH", "evidence": []},
            {"status": "CLOSED", "priority": "LOW", "evidence": []},
        ]
        incidents = [{"status": "OPEN", "severity": "HIGH"}]
        alerts = [{"severity": "HIGH"}]
        patches = self._patch(history=history, cases=cases, incidents=incidents, alerts=alerts,
                              summary={"total": 2, "pending_approval": 1})
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            report = lessons.build_lessons_report()
        self.assertEqual(report["data_state"], "OBSERVED")
        self.assertEqual(report["summary"]["detections"], 3)
        self.assertEqual(report["summary"]["distinct_rules"], 2)
        self.assertEqual(report["detections"]["by_rule"]["R1"], 2)
        self.assertEqual(report["cases"]["by_status"]["OPEN"], 1)
        joined = " ".join(report["recommendations"])
        self.assertIn("R1", joined)
        self.assertIn("evidence", joined)
        self.assertIn("pending approval", joined)

    def test_registry_dispatches_lessons(self):
        from reports import registry
        with mock.patch.object(lessons, "build_lessons_report", return_value={"report_type": "LESSONS"}) as builder:
            result = registry.build_report("LESSONS", limit=10)
        self.assertEqual(result["report_type"], "LESSONS")
        builder.assert_called_once_with(limit=10)


class RecoveryLessonsApiTests(unittest.TestCase):
    def test_lessons_in_payload(self):
        import api_server
        payload = api_server._payload("/api/v1/reports/lessons")
        self.assertEqual(payload["report_type"], "LESSONS")


if __name__ == "__main__":
    unittest.main()
