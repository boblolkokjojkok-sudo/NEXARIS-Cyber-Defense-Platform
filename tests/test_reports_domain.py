import unittest
from unittest import mock

from reports import dfir, executive, incident, posture, registry, response


def _patch_sources(dashboard=None, alerts=None, incidents=None, cases=None, health=None):
    values = {
        "soc_dashboard": dashboard if dashboard is not None else {},
        "alert_manager": alerts if alerts is not None else [],
        "incident_manager": incidents if incidents is not None else [],
        "case_manager": cases if cases is not None else [],
        "analyzer_health": health if health is not None else {},
    }
    replacements = {}
    for name, value in values.items():
        replacement = mock.Mock()
        replacement.snapshot.return_value = value
        replacements[name] = replacement
    return mock.patch.multiple(posture, **replacements)


class ReportsRegistryTests(unittest.TestCase):
    def test_lists_stable_report_types(self):
        types = {item["report_type"] for item in registry.list_reports()}
        self.assertEqual(types, {"SECURITY_POSTURE", "EXECUTIVE", "CASE_INVESTIGATION", "INCIDENT", "DFIR", "RESPONSE", "LESSONS"})

    def test_unknown_report_type_is_rejected(self):
        with self.assertRaises(ValueError):
            registry.build_report("NOPE")

    def test_case_investigation_requires_case_id(self):
        with self.assertRaises(ValueError):
            registry.build_report("CASE_INVESTIGATION")

    def test_case_investigation_dispatches_to_builder(self):
        with mock.patch.object(
            registry.investigation_report,
            "build_case_report",
            return_value={"report_type": "CASE_INVESTIGATION"},
        ) as builder:
            result = registry.build_report("CASE_INVESTIGATION", case_id="c1", depth=4, timeline_limit=10)
        self.assertEqual(result["report_type"], "CASE_INVESTIGATION")
        builder.assert_called_once_with("c1", depth=4, timeline_limit=10)

    def test_incident_requires_incident_id(self):
        with self.assertRaises(ValueError):
            registry.build_report("INCIDENT")

    def test_incident_dispatches_to_builder(self):
        with mock.patch.object(
            registry.incident, "build_incident_report", return_value={"report_type": "INCIDENT"}
        ) as builder:
            result = registry.build_report("INCIDENT", incident_id="i1", depth=3, timeline_limit=20)
        self.assertEqual(result["report_type"], "INCIDENT")
        builder.assert_called_once_with("i1", depth=3, timeline_limit=20)

    def test_dfir_requires_focus(self):
        with self.assertRaises(ValueError):
            registry.build_report("DFIR")

    def test_dfir_dispatches_to_builder(self):
        with mock.patch.object(
            registry.dfir, "build_dfir_report", return_value={"report_type": "DFIR"}
        ) as builder:
            result = registry.build_report("DFIR", incident_id="i1", audit_limit=5)
        self.assertEqual(result["report_type"], "DFIR")
        builder.assert_called_once_with(incident_id="i1", case_id=None, timeline_limit=200, audit_limit=5)


class SecurityPostureTests(unittest.TestCase):
    def test_no_data_when_everything_empty(self):
        with _patch_sources():
            report = posture.build_security_posture_report()
        self.assertEqual(report["report_type"], "SECURITY_POSTURE")
        self.assertTrue(report["read_only"])
        self.assertEqual(report["posture"]["data_state"], "NO_DATA")
        self.assertEqual(report["totals"]["packets"], 0)
        self.assertEqual(report["sources"]["alerts"], "NO_DATA")
        self.assertEqual(report["sources"]["dashboard"], "UNAVAILABLE")

    def test_aggregates_real_counts(self):
        dashboard = {
            "packets": 100, "bytes": 2048, "flows": 5, "active_flows": 2, "hosts": 3,
            "security_events_total": 4, "security_events": {"HIGH": 3, "LOW": 1, "BOGUS": 9},
            "capture_mode": "CAPTURING", "capture_status": "CAPTURING", "capture_active": True,
            "capture_interface": "eth0", "local_ip": "10.0.0.5", "capture_error": None,
        }
        alerts = [{
            "alert_id": "a1", "severity": "HIGH", "risk_score": 80, "risk_label": "HIGH",
            "status": "NEW", "event_type": "TEST", "updated_at": 5,
        }]
        incidents = [{
            "incident_id": "i1", "severity": "CRITICAL", "risk_score": 95, "risk_label": "CRITICAL",
            "status": "OPEN", "title": "Test", "alert_ids": ["a1"], "updated_at": 6,
        }]
        cases = [
            {"case_id": "c1", "status": "OPEN", "priority": "HIGH"},
            {"case_id": "c2", "status": "CLOSED", "priority": "LOW"},
        ]
        health = {
            "running": True, "threads": 4, "analysis_errors": {"analyzer": 2},
            "performance": {
                "packets_analyzed": 100, "avg_packet_latency_ms": 0.1,
                "max_packet_latency_ms": 0.2, "recent_latency_p95_ms": 0.15,
            },
        }
        with _patch_sources(dashboard, alerts, incidents, cases, health):
            report = posture.build_security_posture_report()
        self.assertEqual(report["posture"]["data_state"], "OBSERVED")
        self.assertEqual(report["posture"]["severity"], {"CRITICAL": 0, "HIGH": 3, "MEDIUM": 0, "LOW": 1, "INFO": 0})
        self.assertEqual(report["posture"]["incident_severity"]["CRITICAL"], 1)
        self.assertEqual(report["posture"]["case_status"]["CLOSED"], 1)
        self.assertEqual(report["health"]["analyzer_errors"], 2)
        self.assertEqual(report["top_incidents"][0]["incident_id"], "i1")
        self.assertEqual(report["top_risk_alerts"][0]["alert_id"], "a1")
        self.assertEqual(report["capture"]["mode"], "CAPTURING")


class ExecutiveReportTests(unittest.TestCase):
    def test_executive_derives_from_posture(self):
        base = {
            "report_type": "SECURITY_POSTURE",
            "generated_at": "2020-01-01T00:00:00+00:00",
            "platform": {"version": "48.9.17"},
            "totals": {"packets": 1},
            "posture": {"data_state": "OBSERVED", "incident_severity": {"CRITICAL": 2, "HIGH": 0}},
            "top_risk_alerts": [], "top_incidents": [],
            "health": {"analyzer_errors": 0},
            "limitations": ["x"],
        }
        with mock.patch.object(executive.posture, "build_security_posture_report", return_value=base):
            report = executive.build_executive_report()
        self.assertEqual(report["report_type"], "EXECUTIVE")
        self.assertTrue(report["read_only"])
        self.assertEqual(report["data_state"], "OBSERVED")
        self.assertTrue(any("CRITICAL" in item for item in report["recommendations"]))
        self.assertEqual(report["limitations"], ["x"])

    def test_executive_no_data_recommendation(self):
        base = {"posture": {"data_state": "NO_DATA"}, "health": {}, "totals": {}, "limitations": []}
        with mock.patch.object(executive.posture, "build_security_posture_report", return_value=base):
            report = executive.build_executive_report()
        self.assertEqual(report["data_state"], "NO_DATA")
        self.assertTrue(any("No telemetry" in item for item in report["recommendations"]))


class IncidentReportTests(unittest.TestCase):
    def _case(self, **overrides):
        case = {
            "incident": {
                "incident_id": "i1", "title": "Test", "severity": "HIGH",
                "status": "OPEN", "risk_score": 80, "risk_label": "HIGH",
            },
            "summary": {
                "alert_count": 1, "event_count": 2, "flow_count": 3,
                "top_sources": [["10.0.0.1", 2]], "top_destinations": [["10.0.0.2", 1]],
                "event_types": ["TEST"],
            },
            "alerts": [{"alert_id": "a1"}], "events": [{"event_id": "e1"}], "flows": [{"flow_id": "f1"}],
        }
        case.update(overrides)
        return case

    def _patch(self, case, graph=None, attack=None, origin=None, timeline=None, lifecycle=None):
        return mock.patch.multiple(
            incident,
            investigation_engine=mock.Mock(**{"build_incident.return_value": case}),
            investigation_graph=mock.Mock(**{"build_graph.return_value": graph or {"nodes": [], "edges": [], "warnings": []}}),
            attack_path=mock.Mock(**{"project_attack_path.return_value": attack or {"paths": [], "warnings": []}}),
            origin_analysis=mock.Mock(**{"project_origin_analysis.return_value": origin or {"candidates": [], "warnings": []}}),
            investigation_timeline=mock.Mock(**{"build_timeline.return_value": timeline or {"events": [], "warnings": []}}),
            investigation_lifecycle=mock.Mock(**{"snapshot.return_value": lifecycle or {"chain": [], "warnings": []}}),
        )

    def test_missing_incident_raises(self):
        with mock.patch.object(incident.investigation_engine, "build_incident", return_value=None):
            with self.assertRaises(ValueError):
                incident.build_incident_report("missing")

    def test_builds_read_only_incident_report(self):
        with self._patch(self._case()):
            report = incident.build_incident_report("i1")
        self.assertEqual(report["report_type"], "INCIDENT")
        self.assertTrue(report["read_only"])
        self.assertEqual(report["completeness"], "COMPLETE")
        self.assertEqual(report["facts"]["severity"], "HIGH")
        self.assertEqual([a["ip"] for a in report["affected_assets"]], ["10.0.0.1", "10.0.0.2"])
        self.assertTrue(report["recommendations"])
        self.assertTrue(any("not confirmed victims" in item for item in report["limitations"]))

    def test_partial_when_sections_warn(self):
        with self._patch(self._case(), graph={"nodes": [], "edges": [], "warnings": ["missing telemetry"]}):
            report = incident.build_incident_report("i1")
        self.assertEqual(report["completeness"], "PARTIAL")
        self.assertIn("missing telemetry", report["warnings"])


class DfirReportTests(unittest.TestCase):
    def test_requires_focus(self):
        with self.assertRaises(ValueError):
            dfir.build_dfir_report()

    def test_builds_evidence_and_audit_chain(self):
        cases = [{
            "case_id": "c1", "incident_id": "i1",
            "evidence": [{
                "evidence_id": "ev1", "case_id": "c1", "created_at": "2020-01-01",
                "kind": "pcap", "ref_id": "r1", "label": "Capture",
            }],
        }]
        audit = [{"action": "case_created", "details": {"case_id": "c1"}}, {"action": "other", "details": {}}]
        with mock.patch.object(dfir.case_manager, "snapshot", return_value=cases), \
             mock.patch.object(dfir.audit_log, "recent", return_value=audit), \
             mock.patch.object(dfir.investigation_timeline, "build_timeline", return_value={"events": [1], "warnings": []}):
            report = dfir.build_dfir_report(case_id="c1")
        self.assertEqual(report["report_type"], "DFIR")
        self.assertTrue(report["read_only"])
        self.assertEqual(report["summary"]["cases"], 1)
        self.assertEqual(report["summary"]["evidence"], 1)
        self.assertEqual(report["summary"]["audit_entries"], 1)
        self.assertEqual(report["summary"]["timeline_events"], 1)
        self.assertEqual(report["completeness"], "COMPLETE")
        self.assertFalse(report["integrity"]["payload_storage"])
        self.assertEqual(report["integrity"]["hash_chaining"], "SHA256_LOCAL")

    def test_empty_focus_reports_no_data(self):
        with mock.patch.object(dfir.case_manager, "snapshot", return_value=[]), \
             mock.patch.object(dfir.audit_log, "recent", return_value=[]), \
             mock.patch.object(dfir.investigation_timeline, "build_timeline", return_value={"events": [], "warnings": []}):
            report = dfir.build_dfir_report(incident_id="i9")
        self.assertEqual(report["summary"]["evidence"], 0)
        self.assertEqual(report["completeness"], "PARTIAL")
        self.assertTrue(report["warnings"])


class ResponseReportTests(unittest.TestCase):
    def test_global_report_no_data(self):
        with mock.patch.object(response.approvals, "snapshot", return_value=[]):
            report = response.build_response_report()
        self.assertEqual(report["report_type"], "RESPONSE")
        self.assertTrue(report["read_only"])
        self.assertEqual(report["data_state"], "NO_DATA")
        self.assertEqual(report["summary"]["total"], 0)
        self.assertTrue(report["warnings"])

    def test_incident_focus_uses_for_incident(self):
        rows = [{
            "action_id": "act-1", "action_type": "ISOLATE_HOST", "target": "10.0.0.5",
            "risk_level": "CRITICAL", "status": "PENDING_APPROVAL", "requested_by": "alice",
            "requires_approval": True, "approvals": [], "rejections": [],
            "executed_by": None, "verified_by": None, "verification_outcome": None,
            "playbook_id": None, "incident_id": "i1", "case_id": None,
        }]
        with mock.patch.object(response.approvals, "for_incident", return_value=rows) as for_incident:
            report = response.build_response_report(incident_id="i1")
        for_incident.assert_called_once_with("i1")
        self.assertEqual(report["focus"], {"kind": "incident", "id": "i1"})
        self.assertEqual(report["data_state"], "OBSERVED")
        self.assertEqual(report["summary"]["pending_approval"], 1)
        self.assertEqual(report["actions"][0]["action_id"], "act-1")

    def test_case_focus_uses_for_case(self):
        with mock.patch.object(response.approvals, "for_case", return_value=[]) as for_case:
            report = response.build_response_report(case_id="c1")
        for_case.assert_called_once_with("c1")
        self.assertEqual(report["focus"], {"kind": "case", "id": "c1"})
        self.assertEqual(report["data_state"], "NO_DATA")

    def test_registry_dispatches_response(self):
        with mock.patch.object(response, "build_response_report", return_value={"report_type": "RESPONSE"}) as builder:
            result = registry.build_report("RESPONSE", incident_id="i1", limit=5)
        self.assertEqual(result["report_type"], "RESPONSE")
        builder.assert_called_once_with(incident_id="i1", case_id=None, limit=5)


class ResponseLinkageTests(unittest.TestCase):
    def setUp(self):
        from response import approvals
        self.approvals = approvals
        approvals.reset()

    def test_incident_report_includes_response_section(self):
        case = {
            "incident": {"incident_id": "i1", "title": "T", "severity": "HIGH", "status": "OPEN"},
            "summary": {"alert_count": 0, "event_count": 0, "flow_count": 0, "top_sources": [], "top_destinations": []},
            "alerts": [], "events": [], "flows": [],
        }
        self.approvals.request_action("ISOLATE_HOST", "10.0.0.5", "alice", incident_id="i1")
        with mock.patch.object(incident.investigation_engine, "build_incident", return_value=case), \
             mock.patch.object(incident.investigation_graph, "build_graph", return_value={"nodes": [], "edges": [], "warnings": []}), \
             mock.patch.object(incident.attack_path, "project_attack_path", return_value={"paths": [], "warnings": []}), \
             mock.patch.object(incident.origin_analysis, "project_origin_analysis", return_value={"candidates": [], "warnings": []}), \
             mock.patch.object(incident.investigation_timeline, "build_timeline", return_value={"events": [], "warnings": []}), \
             mock.patch.object(incident.investigation_lifecycle, "snapshot", return_value={"chain": [], "warnings": []}):
            report = incident.build_incident_report("i1")
        self.assertEqual(report["response"]["data_state"], "OBSERVED")
        self.assertEqual(report["response"]["summary"]["pending_approval"], 1)
        self.assertTrue(any("maker-checker" in item for item in report["recommendations"]))

    def test_dfir_report_includes_response_inventory(self):
        self.approvals.request_action("ISOLATE_HOST", "10.0.0.5", "alice", incident_id="i9")
        with mock.patch.object(dfir.case_manager, "snapshot", return_value=[]), \
             mock.patch.object(dfir.audit_log, "recent", return_value=[]), \
             mock.patch.object(dfir.investigation_timeline, "build_timeline", return_value={"events": [], "warnings": []}):
            report = dfir.build_dfir_report(incident_id="i9")
        self.assertEqual(report["summary"]["response_actions"], 1)
        self.assertEqual(report["response_inventory"][0]["action_type"], "ISOLATE_HOST")


class ReportsApiTests(unittest.TestCase):
    def test_reports_endpoints(self):
        import api_server
        listing = api_server._payload("/api/v1/reports")
        self.assertIn("reports", listing)
        posture_report = api_server._payload("/api/v1/reports/posture")
        self.assertEqual(posture_report["report_type"], "SECURITY_POSTURE")
        executive_report = api_server._payload("/api/v1/reports/executive")
        self.assertEqual(executive_report["report_type"], "EXECUTIVE")
        self.assertIsNone(api_server._payload("/api/v1/reports/unknown"))

if __name__ == "__main__":
    unittest.main()
