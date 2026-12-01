import unittest
from unittest import mock

from response import approvals, blast_radius, playbooks


class PlaybookCatalogTests(unittest.TestCase):
    def test_catalog_is_read_only_and_manual(self):
        catalog = playbooks.catalog()
        self.assertTrue(catalog)
        for item in catalog:
            self.assertFalse(item["response_actions"] == [])
            for action in item["response_actions"]:
                self.assertFalse(action["automated"])
                self.assertEqual(action["enforcement"], "MANUAL")

    def test_high_risk_actions_require_approval(self):
        for name in ("RESTRICT_SESSION", "BLOCK_INDICATOR", "ISOLATE_HOST"):
            meta = playbooks.ACTION_TYPES[name]
            self.assertTrue(meta["requires_approval"])
            self.assertIn(meta["risk_level"], {"HIGH", "CRITICAL"})

    def test_low_risk_actions_do_not_require_approval(self):
        for name in ("MONITOR", "COLLECT_EVIDENCE", "NOTIFY_OWNER"):
            self.assertFalse(playbooks.ACTION_TYPES[name]["requires_approval"])

    def test_unknown_playbook_is_reported(self):
        result = playbooks.recommend("NOT_A_REAL_PLAYBOOK")
        self.assertFalse(result["known"])
        self.assertTrue(result["investigation_steps"])


class MakerCheckerTests(unittest.TestCase):
    def setUp(self):
        approvals.reset()

    def test_low_risk_action_is_auto_approved(self):
        record = approvals.request_action("MONITOR", "10.0.0.5", "alice")
        self.assertEqual(record["status"], approvals.APPROVED)
        self.assertFalse(record["requires_approval"])
        self.assertFalse(record["automated"])

    def test_high_risk_action_starts_pending(self):
        record = approvals.request_action("ISOLATE_HOST", "10.0.0.5", "alice")
        self.assertEqual(record["status"], approvals.PENDING)
        self.assertTrue(record["requires_approval"])

    def test_maker_cannot_approve_own_request(self):
        record = approvals.request_action("ISOLATE_HOST", "10.0.0.5", "alice")
        with self.assertRaises(ValueError):
            approvals.approve(record["action_id"], "alice")

    def test_second_actor_can_approve(self):
        record = approvals.request_action("ISOLATE_HOST", "10.0.0.5", "alice")
        approved = approvals.approve(record["action_id"], "bob", "reviewed")
        self.assertEqual(approved["status"], approvals.APPROVED)
        self.assertEqual(approved["approvals"][0]["approver"], "bob")

    def test_full_lifecycle_requires_ordered_transitions(self):
        record = approvals.request_action("RESTRICT_SESSION", "10.0.0.9", "alice")
        action_id = record["action_id"]
        with self.assertRaises(ValueError):
            approvals.mark_executed(action_id, "alice")
        approvals.approve(action_id, "bob")
        executed = approvals.mark_executed(action_id, "bob", "applied manually")
        self.assertEqual(executed["status"], approvals.EXECUTED)
        self.assertTrue(executed["executed_at"])
        verified = approvals.verify(action_id, "carol", "SUCCESS", "confirmed")
        self.assertEqual(verified["status"], approvals.VERIFIED)
        self.assertEqual(verified["verification_outcome"], "SUCCESS")

    def test_invalid_verification_outcome_rejected(self):
        record = approvals.request_action("ISOLATE_HOST", "10.0.0.5", "alice")
        approvals.approve(record["action_id"], "bob")
        approvals.mark_executed(record["action_id"], "bob")
        with self.assertRaises(ValueError):
            approvals.verify(record["action_id"], "carol", "MAYBE")

    def test_reject_and_cancel_paths(self):
        pending = approvals.request_action("BLOCK_INDICATOR", "1.2.3.4", "alice")
        rejected = approvals.reject(pending["action_id"], "bob", "false positive")
        self.assertEqual(rejected["status"], approvals.REJECTED)
        self.assertEqual(rejected["rejections"][0]["approver"], "bob")
        cancelled = approvals.request_action("MONITOR", "1.2.3.4", "alice")
        self.assertEqual(approvals.cancel(cancelled["action_id"], "alice")["status"], approvals.CANCELLED)

    def test_unknown_action_type_rejected(self):
        with self.assertRaises(ValueError):
            approvals.request_action("DESTROY_EVERYTHING", "1.2.3.4", "alice")

    def test_audit_is_written(self):
        with mock.patch.object(approvals.audit_log, "record") as record:
            approvals.request_action("MONITOR", "10.0.0.5", "alice")
        record.assert_called_once()
        self.assertEqual(record.call_args[0][0], "response_action_requested")

    def test_snapshot_and_get(self):
        record = approvals.request_action("MONITOR", "10.0.0.5", "alice")
        self.assertEqual(approvals.get(record["action_id"])["action_id"], record["action_id"])
        self.assertEqual(len(approvals.snapshot()), 1)
        self.assertIsNone(approvals.get("missing"))

    def test_filters_by_incident_and_case(self):
        approvals.request_action("MONITOR", "10.0.0.5", "alice", incident_id="i1")
        approvals.request_action("MONITOR", "10.0.0.6", "alice", case_id="c1")
        self.assertEqual(len(approvals.for_incident("i1")), 1)
        self.assertEqual(len(approvals.for_case("c1")), 1)
        self.assertEqual(approvals.for_incident("nope"), [])
        self.assertEqual(approvals.for_case(""), [])

    def test_summary_counts_status_and_risk(self):
        low = approvals.request_action("MONITOR", "10.0.0.5", "alice")
        high = approvals.request_action("ISOLATE_HOST", "10.0.0.6", "alice")
        approvals.approve(high["action_id"], "bob")
        approvals.mark_executed(high["action_id"], "bob")
        approvals.verify(high["action_id"], "carol", "SUCCESS")
        result = approvals.summary()
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["by_status"].get(approvals.VERIFIED), 1)
        self.assertEqual(result["by_status"].get(approvals.APPROVED), 1)
        self.assertEqual(result["verified"], 1)
        self.assertEqual(result["by_verification_outcome"].get("SUCCESS"), 1)
        self.assertEqual(result["automated"], 0)


class BlastRadiusTests(unittest.TestCase):
    def test_requires_target(self):
        with self.assertRaises(ValueError):
            blast_radius.assess()

    def test_no_data_without_flows(self):
        with mock.patch.object(blast_radius.flow_engine, "snapshot", return_value=[]):
            result = blast_radius.assess("10.0.0.5")
        self.assertEqual(result["data_state"], "NO_DATA")
        self.assertEqual(result["observed"]["flows"], 0)
        self.assertEqual(result["business_criticality"], "UNKNOWN")

    def test_observed_context(self):
        flows = [
            {"flow_id": "f1", "src_ip": "10.0.0.5", "dst_ip": "8.8.8.8", "src_port": 51000, "dst_port": 443, "protocol": "TCP", "last_seen": 0},
            {"flow_id": "f2", "src_ip": "10.0.0.5", "dst_ip": "1.1.1.1", "src_port": 51001, "dst_port": 53, "protocol": "UDP", "last_seen": 0},
        ]
        with mock.patch.object(blast_radius.flow_engine, "snapshot", return_value=flows), \
             mock.patch.object(blast_radius.host_intelligence, "get", return_value={"bytes": 1234}), \
             mock.patch.object(blast_radius.server_monitor, "get_profile", return_value=None):
            result = blast_radius.assess("10.0.0.5")
        self.assertEqual(result["data_state"], "OBSERVED")
        self.assertEqual(result["observed"]["flows"], 2)
        self.assertIn("8.8.8.8", result["observed"]["peers"])
        self.assertIn("443", result["observed"]["ports"])
        self.assertEqual(result["observed"]["host_bytes"], 1234)
        self.assertEqual(result["assessment"]["isolation_impact"], "UNKNOWN")


class ResponseApiTests(unittest.TestCase):
    def test_playbook_endpoint(self):
        import api_server
        payload = api_server._payload("/api/v1/response/playbooks")
        self.assertIn("playbooks", payload)
        self.assertIn("action_types", payload)
        actions = api_server._payload("/api/v1/response/actions")
        self.assertIn("actions", actions)


if __name__ == "__main__":
    unittest.main()
