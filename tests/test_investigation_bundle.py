import sys
from types import SimpleNamespace

import investigation_bundle


def test_case_bundle_is_read_only_and_composes_projections(monkeypatch):
    calls = []
    lifecycle = {"warnings": [], "object": {"id": "case:c1"}}
    graph = {"warnings": [], "focus_id": "case:c1", "nodes": [], "edges": [], "paths": []}
    attack = {"warnings": [], "path_count": 0, "paths": []}
    origin = {"warnings": [], "candidates": [], "paths": []}
    timeline = {"warnings": [], "events": [], "pagination": {"returned": 0}}

    class Lifecycle:
        @staticmethod
        def snapshot(**kwargs):
            calls.append(("lifecycle", kwargs)); return lifecycle
    class Graph:
        @staticmethod
        def build_graph(**kwargs):
            calls.append(("graph", kwargs)); return graph
    class Attack:
        @staticmethod
        def project_attack_path(g, **kwargs):
            calls.append(("attack", kwargs)); return attack
    class Origin:
        @staticmethod
        def project_origin_analysis(g, **kwargs):
            calls.append(("origin", kwargs)); return origin
    class Timeline:
        @staticmethod
        def build_timeline(**kwargs):
            calls.append(("timeline", kwargs)); return timeline

    monkeypatch.setitem(sys.modules, "investigation_lifecycle", Lifecycle)
    monkeypatch.setitem(sys.modules, "investigation_graph", Graph)
    monkeypatch.setitem(sys.modules, "attack_path", Attack)
    monkeypatch.setitem(sys.modules, "origin_analysis", Origin)
    monkeypatch.setitem(sys.modules, "investigation_timeline", Timeline)

    result = investigation_bundle.build_case_bundle("c1", depth=5, timeline_limit=25)
    assert result["case_id"] == "c1"
    assert result["read_only"] is True
    assert set(result) == {"case_id", "read_only", "lifecycle", "graph", "attack_path", "origin_analysis", "timeline", "warnings"}
    assert [name for name, _ in calls] == ["lifecycle", "graph", "attack", "origin", "timeline"]
