import unittest
from unittest import mock

from core import evidence


class EvidenceTaxonomyTests(unittest.TestCase):
    def test_taxonomy_constants(self):
        self.assertEqual(
            evidence.EVIDENCE_CLASSES,
            ("OBSERVED", "CORRELATED", "INFERRED", "CONFIRMED", "UNKNOWN"),
        )
        self.assertEqual(evidence.CONFIDENCE_LEVELS, ("NONE", "LOW", "MEDIUM", "HIGH"))

    def test_normalizers_fall_back(self):
        self.assertEqual(evidence.normalize_evidence_class("observed"), "OBSERVED")
        self.assertEqual(evidence.normalize_evidence_class("bogus"), "UNKNOWN")
        self.assertEqual(evidence.normalize_evidence_class(None), "UNKNOWN")
        self.assertEqual(evidence.normalize_confidence("high"), "HIGH")
        self.assertEqual(evidence.normalize_confidence("9"), "NONE")

    def test_evidence_record_defaults_confidence_by_class(self):
        self.assertEqual(evidence.evidence_record("OBSERVED")["confidence"], "MEDIUM")
        self.assertEqual(evidence.evidence_record("INFERRED")["confidence"], "LOW")
        self.assertEqual(evidence.evidence_record("CONFIRMED")["confidence"], "HIGH")
        self.assertEqual(evidence.evidence_record("UNKNOWN")["confidence"], "NONE")

    def test_evidence_record_explicit_confidence_and_lists(self):
        record = evidence.evidence_record("OBSERVED", "HIGH", basis=["a"], limitations=["b"])
        self.assertEqual(record["confidence"], "HIGH")
        self.assertEqual(record["basis"], ["a"])
        self.assertEqual(record["limitations"], ["b"])


class DetectionClassificationTests(unittest.TestCase):
    def test_direct_detectors_are_observed_without_false_high_confidence(self):
        for category in ("rule", "anomaly", "indicator", "context"):
            record = evidence.classify_detection(category, ["x"])
            self.assertEqual(record["evidence_class"], "OBSERVED")
            self.assertEqual(record["confidence"], "MEDIUM")

    def test_detector_without_conditions_is_medium(self):
        record = evidence.classify_detection("anomaly", [])
        self.assertEqual(record["confidence"], "MEDIUM")

    def test_correlation_is_correlated(self):
        record = evidence.classify_detection("correlation")
        self.assertEqual(record["evidence_class"], "CORRELATED")

    def test_unknown_category(self):
        self.assertEqual(evidence.classify_detection("mystery")["evidence_class"], "UNKNOWN")

    def test_detection_never_claims_confirmed(self):
        for category in ("rule", "anomaly", "indicator", "context", "correlation"):
            self.assertNotEqual(evidence.classify_detection(category, ["x"])["evidence_class"], "CONFIRMED")


class DetectionPipelineEvidenceTests(unittest.TestCase):
    def test_findings_carry_evidence_class(self):
        from security import detection_pipeline
        detection_pipeline.reset()
        findings = detection_pipeline.evaluate({
            "src_ip": "10.0.0.5", "dst_ip": "8.8.8.8",
            "src_port": 50000, "dst_port": 443, "protocol": "TCP",
            "packets": 10, "bytes": 1000, "duration": 5,
            "retransmissions": 3, "duplicate_acks": 0,
            "byte_rate": 200, "packet_rate": 2, "flow_id": "f-evidence",
        }, new_flow=True)
        self.assertTrue(findings)
        for finding in findings:
            self.assertIn("evidence_class", finding)
            self.assertIn("confidence", finding)
            self.assertIn(finding["evidence_class"], evidence.EVIDENCE_CLASSES)

    def test_snapshot_exposes_evidence_summary(self):
        from security import detection_pipeline
        detection_pipeline.reset()
        detection_pipeline.evaluate({
            "src_ip": "10.0.0.5", "dst_ip": "8.8.8.8",
            "src_port": 50000, "dst_port": 443, "protocol": "TCP",
            "packets": 10, "bytes": 1000, "duration": 5,
            "retransmissions": 3, "duplicate_acks": 0,
            "byte_rate": 200, "packet_rate": 2, "flow_id": "f-evidence2",
        }, new_flow=True)
        snapshot = detection_pipeline.snapshot()
        self.assertIn("evidence", snapshot)
        self.assertIn("by_class", snapshot["evidence"])


class EvidenceSummaryTests(unittest.TestCase):
    def test_summarize_counts(self):
        rows = [
            {"evidence_class": "OBSERVED", "confidence": "HIGH"},
            {"evidence_class": "OBSERVED", "confidence": "MEDIUM"},
            {"evidence_class": "CORRELATED", "confidence": "MEDIUM"},
            {"evidence_class": "bogus"},
        ]
        result = evidence.summarize(rows)
        self.assertEqual(result["total"], 4)
        self.assertEqual(result["by_class"]["OBSERVED"], 2)
        self.assertEqual(result["by_class"]["CORRELATED"], 1)
        self.assertEqual(result["by_class"]["UNKNOWN"], 1)
        self.assertEqual(result["by_confidence"]["NONE"], 1)


class EvidenceForReportTests(unittest.TestCase):
    def test_no_data_is_unknown(self):
        record = evidence.for_report({"data_state": "NO_DATA", "completeness": "PARTIAL"})
        self.assertEqual(record["evidence_class"], "UNKNOWN")
        self.assertEqual(record["confidence"], "NONE")

    def test_partial_is_observed_low(self):
        record = evidence.for_report({"data_state": "OBSERVED", "completeness": "PARTIAL"})
        self.assertEqual(record["evidence_class"], "OBSERVED")
        self.assertEqual(record["confidence"], "NONE")

    def test_complete_is_observed_medium(self):
        record = evidence.for_report({"data_state": "OBSERVED", "completeness": "COMPLETE"})
        self.assertEqual(record["evidence_class"], "OBSERVED")
        self.assertEqual(record["confidence"], "NONE")

    def test_nested_posture_data_state(self):
        record = evidence.for_report({"posture": {"data_state": "NO_DATA"}})
        self.assertEqual(record["evidence_class"], "UNKNOWN")

    def test_report_never_confirmed(self):
        for state in ("OBSERVED", "NO_DATA", "UNAVAILABLE"):
            self.assertNotEqual(evidence.for_report({"data_state": state})["evidence_class"], "CONFIRMED")

    def test_report_without_data_state_is_unknown(self):
        result = evidence.for_report({"title": "empty projection"})
        self.assertEqual(result["evidence_class"], "UNKNOWN")
        self.assertEqual(result["confidence"], "NONE")


class ReportEvidenceIntegrationTests(unittest.TestCase):
    def test_registry_attaches_evidence_to_every_report(self):
        from reports import registry
        for report_type in ("SECURITY_POSTURE", "EXECUTIVE", "LESSONS"):
            report = registry.build_report(report_type)
            self.assertIn("evidence", report)
            self.assertIn(report["evidence"]["evidence_class"], evidence.EVIDENCE_CLASSES)

    def test_response_report_gets_evidence(self):
        from reports import registry
        with mock.patch("response.approvals.snapshot", return_value=[]):
            report = registry.build_report("RESPONSE")
        self.assertEqual(report["evidence"]["evidence_class"], "UNKNOWN")

    def test_evidence_endpoint(self):
        import api_server
        payload = api_server._payload("/api/v1/evidence/classes")
        self.assertEqual(payload["evidence_classes"], list(evidence.EVIDENCE_CLASSES))
        self.assertEqual(payload["confidence_levels"], list(evidence.CONFIDENCE_LEVELS))


if __name__ == "__main__":
    unittest.main()
