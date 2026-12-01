from attack_path import project_attack_path
from origin_analysis import project_origin_analysis


def _graph():
    nodes = [
        {"id": "host:h1", "type": "host"},
        {"id": "flow:f1", "type": "flow"},
        {"id": "event:e1", "type": "event"},
        {"id": "detection:d1", "type": "detection"},
        {"id": "alert:a1", "type": "alert"},
    ]
    edges = [
        {"source": "flow:f1", "target": "event:e1", "relation": "FLOW_EVENT"},
        {"source": "event:e1", "target": "detection:d1", "relation": "EVENT_DETECTION"},
        {"source": "event:e1", "target": "alert:a1", "relation": "EVENT_ALERT"},
        {"source": "host:h1", "target": "flow:f1", "relation": "SOURCE_HOST"},
    ]
    return {"nodes": nodes, "edges": edges, "focus_id": "alert:a1", "paths": [
        {"nodes": ["host:h1", "flow:f1", "event:e1", "alert:a1"], "relations": ["SOURCE_HOST", "FLOW_EVENT", "EVENT_ALERT"]}
    ], "warnings": []}


def test_attack_path_is_observed_graph_relationship():
    result = project_attack_path(_graph())
    assert result["path_count"] == 1
    assert result["paths"][0]["evidence_status"] == "OBSERVED"
    assert any(w["code"] == "ATTACK_PATH_NOT_PROOF_OF_ATTACK" for w in result["warnings"])


def test_origin_analysis_does_not_attribute_attacker():
    result = project_origin_analysis(_graph())
    assert result["candidates"][0]["origin_id"] == "host:h1"
    assert result["candidates"][0]["attribution"] == "UNKNOWN"
    assert any(w["code"] == "ORIGIN_IS_CANDIDATE_ONLY" for w in result["warnings"])
