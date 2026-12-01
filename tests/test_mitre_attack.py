import unittest

import mitre_attack


class CatalogTests(unittest.TestCase):
    def test_catalog_is_valid(self):
        self.assertEqual(mitre_attack.validate_catalog(), [])

    def test_mapped_techniques_exist_in_catalog(self):
        for rule_id, entry in mitre_attack.RULE_MAPPINGS.items():
            for technique_id in entry["technique_ids"]:
                self.assertIn(technique_id, mitre_attack.TECHNIQUES, rule_id)

    def test_technique_metadata_is_complete(self):
        for technique_id, meta in mitre_attack.TECHNIQUES.items():
            self.assertTrue(meta["name"])
            self.assertTrue(meta["tactic"])
            self.assertTrue(meta["reference"].startswith(mitre_attack.ATTACK_REFERENCE_BASE))

    def test_confidence_never_high(self):
        for entry in mitre_attack.RULE_MAPPINGS.values():
            self.assertIn(entry["confidence"], ("LOW", "MEDIUM"))

    def test_catalog_lists_mapped_detectors(self):
        rows = {row["technique_id"]: row for row in mitre_attack.catalog()}
        self.assertEqual(rows["T1021"]["mapped_detectors"], [])

    def test_coverage_is_auditable(self):
        coverage = mitre_attack.coverage()
        self.assertEqual(coverage["catalog_version"], mitre_attack.CATALOG_VERSION)
        self.assertIn("INDICATOR_LEGACY_REMOTE_SERVICE", coverage["candidate_detectors"])
        self.assertIn("ANOMALY_FLOW_BURST", coverage["unmapped_detectors"])
        self.assertTrue(coverage["limitations"])

    def test_d3fend_is_explicitly_unavailable(self):
        result = mitre_attack.lookup("INDICATOR_LEGACY_REMOTE_SERVICE")
        self.assertEqual(result["defensive_countermeasures"]["status"], "UNAVAILABLE")
        self.assertEqual(result["defensive_countermeasures"]["techniques"], [])


class LookupTests(unittest.TestCase):
    def test_legacy_remote_service_maps_to_remote_services(self):
        result = mitre_attack.lookup("INDICATOR_LEGACY_REMOTE_SERVICE")
        self.assertFalse(result["mapped"])
        self.assertEqual([t["technique_id"] for t in result["candidate_techniques"]], ["T1021"])
        self.assertEqual(result["mapping_confidence"], "NONE")
        self.assertTrue(result["rationale"])

    def test_reliability_anomaly_is_deliberately_unmapped(self):
        result = mitre_attack.lookup("ANOMALY_TCP_RETRANSMISSION")
        self.assertFalse(result["mapped"])
        self.assertEqual(result["techniques"], [])
        self.assertEqual(result["mapping_confidence"], "NONE")
        self.assertIn("reliability", result["rationale"].lower())

    def test_unknown_rule_is_unknown_not_decorative(self):
        result = mitre_attack.lookup("NOT_A_REAL_RULE")
        self.assertFalse(result["mapped"])
        self.assertEqual(result["mapping_confidence"], "NONE")

    def test_lookup_is_case_insensitive(self):
        self.assertEqual(mitre_attack.lookup("indicator_legacy_remote_service")["mapping_status"], "UNCONFIRMED")

    def test_empty_rule_id(self):
        result = mitre_attack.lookup(None)
        self.assertEqual(result["rule_id"], "UNKNOWN")
        self.assertFalse(result["mapped"])


class CorrelationMappingTests(unittest.TestCase):
    def test_union_of_contributors(self):
        result = mitre_attack.for_correlation(["INDICATOR_LEGACY_REMOTE_SERVICE", "NEW_SERVER_DNS_DOMAIN"])
        self.assertFalse(result["mapped"])
        self.assertEqual(result["techniques"], [])
        self.assertEqual(result["mapping_confidence"], "NONE")
        self.assertIn("NEW_SERVER_DNS_DOMAIN", result["contributing_rule_ids"])

    def test_no_contributors_stays_unknown(self):
        result = mitre_attack.for_correlation([])
        self.assertFalse(result["mapped"])
        self.assertEqual(result["mapping_confidence"], "NONE")

    def test_unmapped_contributors_only_stays_unknown(self):
        result = mitre_attack.for_correlation(["ANOMALY_TCP_DUPACK", "CONTEXT_PRIVATE_DESTINATION"])
        self.assertFalse(result["mapped"])


class SummarizeTests(unittest.TestCase):
    def test_legacy_mapping_is_not_republished(self):
        row = {"rule_id": "INDICATOR_LEGACY_REMOTE_SERVICE", "mitre": {
            "mapped": True, "catalog_version": "curated-subset-v1",
            "techniques": [{"technique_id": "T1021"}]}}
        result = mitre_attack.summarize([row])
        self.assertEqual(result["mapped"], 0)
        self.assertEqual(result["by_technique"], {})
        self.assertTrue(row["mitre"]["mapped"])

    def test_legacy_correlation_is_revalidated(self):
        result = mitre_attack.summarize([{"mitre": {
            "rule_id": "CORRELATED", "mapped": True,
            "contributing_rule_ids": ["NEW_SERVER_DNS_DOMAIN"],
            "techniques": [{"technique_id": "T1071.004"}]}}])
        self.assertEqual(result["mapped"], 0)

    def test_counts_mapped_and_unmapped(self):
        rows = [
            {"rule_id": "INDICATOR_LEGACY_REMOTE_SERVICE"},
            {"rule_id": "ANOMALY_FLOW_BURST"},
            {"rule_id": "NEW_SERVER_PORT"},
        ]
        result = mitre_attack.summarize(rows)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["mapped"], 0)
        self.assertEqual(result["unmapped"], 3)
        self.assertEqual(result["by_technique"], {})

    def test_empty(self):
        self.assertEqual(mitre_attack.summarize([])["total"], 0)


class DetectionPipelineMappingTests(unittest.TestCase):
    def test_snapshot_revalidates_historical_mitre_block(self):
        from security import detection_pipeline
        detection_pipeline.reset()
        detection_pipeline._history.append({
            "rule_id": "INDICATOR_LEGACY_REMOTE_SERVICE",
            "mitre": {"mapped": True, "techniques": [{"technique_id": "T1021"}]},
        })
        row = detection_pipeline.snapshot()["history"][0]
        self.assertFalse(row["mitre"]["mapped"])
        self.assertTrue(row["mitre"]["mapping_revalidated"])
        self.assertTrue(row["mitre"]["historical_mapping"]["mapped"])

    def _flow(self, flow_id):
        return {
            "src_ip": "192.168.0.10", "dst_ip": "192.168.0.20",
            "src_port": 50000, "dst_port": 23,
            "protocol": "TCP", "packets": 10, "bytes": 1000, "duration": 5,
            "retransmissions": 0, "duplicate_acks": 0,
            "byte_rate": 200, "packet_rate": 2, "flow_id": flow_id,
        }

    def test_findings_carry_attack_mapping(self):
        from security import detection_pipeline
        detection_pipeline.reset()
        findings = detection_pipeline.evaluate(self._flow("f-mitre"), new_flow=True)
        telnet = [f for f in findings if f.get("rule_id") == "INDICATOR_LEGACY_REMOTE_SERVICE"]
        self.assertTrue(telnet)
        mitre = telnet[0]["mitre"]
        self.assertFalse(mitre["mapped"])
        self.assertEqual(mitre["techniques"], [])

    def test_snapshot_exposes_mitre_summary(self):
        from security import detection_pipeline
        detection_pipeline.reset()
        detection_pipeline.evaluate(self._flow("f-mitre2"), new_flow=True)
        snapshot = detection_pipeline.snapshot()
        self.assertIn("mitre", snapshot)
        self.assertEqual(snapshot["mitre"]["mapped"], 0)
        self.assertIn("catalog_version", snapshot["mitre"])


class ExplanationMappingTests(unittest.TestCase):
    def _sources(self):
        from tests.test_investigation_graph import graph_sources
        data = graph_sources()
        data.events[0].update({"rule_id": "INDICATOR_LEGACY_REMOTE_SERVICE"})
        data.detections[0].update({
            "kind": "NETWORK_INDICATOR", "category": "indicator",
            "rule_id": "INDICATOR_LEGACY_REMOTE_SERVICE",
            "evidence": ["protocol=TCP"], "matched_conditions": [],
        })
        return data

    def test_explanation_includes_attack_mapping(self):
        import investigation_explanation
        result = investigation_explanation.explain_sources(
            self._sources(), object_type="event", object_id="event-1")
        mapping = result["attack_mapping"]
        self.assertFalse(mapping["mapped"])
        self.assertEqual(mapping["techniques"], [])
        self.assertIn("MISSING_ATTACK_MAPPING", {w["code"] for w in result["warnings"]})

    def test_unmapped_rule_warns(self):
        import investigation_explanation
        data = self._sources()
        data.events[0]["rule_id"] = "ANOMALY_TCP_RETRANSMISSION"
        data.detections[0]["rule_id"] = "ANOMALY_TCP_RETRANSMISSION"
        result = investigation_explanation.explain_sources(data, object_type="event", object_id="event-1")
        self.assertIn("MISSING_ATTACK_MAPPING", {w["code"] for w in result["warnings"]})
        self.assertFalse(result["attack_mapping"]["mapped"])


class ReportMappingTests(unittest.TestCase):
    def test_incident_report_includes_attack_mapping(self):
        from unittest import mock
        from reports import incident
        case = {
            "incident": {"incident_id": "i1", "title": "T", "severity": "HIGH", "status": "OPEN"},
            "summary": {"alert_count": 0, "event_count": 1, "flow_count": 0, "top_sources": [], "top_destinations": []},
            "alerts": [],
            "events": [{"event_id": "e1", "rule_id": "INDICATOR_LEGACY_REMOTE_SERVICE"}],
            "flows": [],
        }
        with mock.patch.object(incident.investigation_engine, "build_incident", return_value=case), \
             mock.patch.object(incident.investigation_graph, "build_graph", return_value={"nodes": [], "edges": [], "warnings": []}), \
             mock.patch.object(incident.attack_path, "project_attack_path", return_value={"paths": [], "warnings": []}), \
             mock.patch.object(incident.origin_analysis, "project_origin_analysis", return_value={"candidates": [], "warnings": []}), \
             mock.patch.object(incident.investigation_timeline, "build_timeline", return_value={"events": [], "warnings": []}), \
             mock.patch.object(incident.investigation_lifecycle, "snapshot", return_value={"chain": [], "warnings": []}), \
             mock.patch.object(incident.response_approvals, "for_incident", return_value=[]):
            report = incident.build_incident_report("i1")
        section = report["attack_mapping"]
        self.assertEqual(section["techniques"], [])

    def test_incident_report_without_rules_reports_no_data(self):
        from unittest import mock
        from reports import incident
        case = {
            "incident": {"incident_id": "i2", "title": "T", "severity": "LOW", "status": "OPEN"},
            "summary": {"alert_count": 0, "event_count": 0, "flow_count": 0, "top_sources": [], "top_destinations": []},
            "alerts": [], "events": [], "flows": [],
        }
        with mock.patch.object(incident.investigation_engine, "build_incident", return_value=case), \
             mock.patch.object(incident.investigation_graph, "build_graph", return_value={"nodes": [], "edges": [], "warnings": []}), \
             mock.patch.object(incident.attack_path, "project_attack_path", return_value={"paths": [], "warnings": []}), \
             mock.patch.object(incident.origin_analysis, "project_origin_analysis", return_value={"candidates": [], "warnings": []}), \
             mock.patch.object(incident.investigation_timeline, "build_timeline", return_value={"events": [], "warnings": []}), \
             mock.patch.object(incident.investigation_lifecycle, "snapshot", return_value={"chain": [], "warnings": []}), \
             mock.patch.object(incident.response_approvals, "for_incident", return_value=[]):
            report = incident.build_incident_report("i2")
        self.assertEqual(report["attack_mapping"]["data_state"], "NO_DATA")
        self.assertEqual(report["attack_mapping"]["techniques"], [])


class MitreApiTests(unittest.TestCase):
    def test_catalog_endpoint(self):
        import api_server
        payload = api_server._payload("/api/v1/mitre/techniques")
        self.assertEqual(payload["catalog_version"], mitre_attack.CATALOG_VERSION)
        self.assertTrue(payload["techniques"])
        self.assertIn("mapped_detectors", payload["coverage"])


if __name__ == "__main__":
    unittest.main()
