import sys

import investigation_report


def test_case_report_is_read_only_and_composes_bundle(monkeypatch):
    bundle = {
        "case_id": "c1",
        "read_only": True,
        "lifecycle": {"chain": [{"id": 1}]},
        "graph": {"nodes": [1, 2], "edges": [3]},
        "timeline": {"events": [1, 2, 3]},
        "attack_path": {"paths": [1]},
        "origin_analysis": {"candidates": [1, 2]},
        "warnings": [],
    }
    monkeypatch.setattr(investigation_report.investigation_bundle, "build_case_bundle", lambda *a, **k: bundle)
    result = investigation_report.build_case_report("c1", depth=5, timeline_limit=25)
    assert result["report_type"] == "CASE_INVESTIGATION"
    assert result["read_only"] is True
    assert result["completeness"] == "COMPLETE"
    assert result["summary"] == {
        "lifecycle_objects": 1,
        "graph_nodes": 2,
        "graph_edges": 1,
        "timeline_events": 3,
        "attack_paths": 1,
        "origin_candidates": 2,
    }


def test_case_report_becomes_partial_with_warnings(monkeypatch):
    bundle = {
        "case_id": "c2", "lifecycle": {}, "graph": {}, "timeline": {},
        "attack_path": {}, "origin_analysis": {}, "warnings": ["missing telemetry"]
    }
    monkeypatch.setattr(investigation_report.investigation_bundle, "build_case_bundle", lambda *a, **k: bundle)
    result = investigation_report.build_case_report("c2")
    assert result["completeness"] == "PARTIAL"
    assert result["warnings"] == ["missing telemetry"]
