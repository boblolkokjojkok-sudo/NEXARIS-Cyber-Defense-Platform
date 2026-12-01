from __future__ import annotations

from scapy.all import IP, TCP

import alert_manager
import case_manager
import flow_engine
import host_intelligence
import incident_manager
import investigation_graph
import packet_store
import process_intelligence
import state
from security import detection_pipeline


def test_runtime_sources_project_complete_investigation_chain(monkeypatch, tmp_path):
    old_database_path = state.database_path
    monkeypatch.setattr("audit_log.record", lambda *args, **kwargs: None)
    try:
        state.reset_runtime()
        state.database_path = str(tmp_path / "graph-integration.db")
        packet_store.reset()
        host_intelligence.reset()
        process_intelligence.reset()
        alert_manager.reset()
        incident_manager.reset()
        detection_pipeline.reset()

        packet = IP(src="10.30.0.1", dst="10.30.0.2") / TCP(sport=51000, dport=23, flags="S")
        flow_key = flow_engine.record_packet(packet, direction="TX")
        flow = flow_engine.get_flow(flow_key)
        process_info = {
            "status": "MATCHED",
            "pid": 4321,
            "create_time": 1700000000.0,
            "process_name": "python.exe",
            "executable": "C:/Python/python.exe",
            "parent_pid": 100,
            "local_ip": "10.30.0.1",
            "remote_ip": "10.30.0.2",
            "remote_port": 23,
        }
        process_info["process_id"] = process_intelligence.process_id_from_info(process_info)
        flow_engine.update_metadata(flow_key, {
            **process_info,
            "process_status": "MATCHED",
        })
        flow = flow_engine.get_flow(flow_key)
        host_intelligence.observe_flow(flow)
        process_intelligence.observe_flow(flow, process_info)
        packet_store.record(packet, direction="TX", flow_key=flow_key)

        findings = detection_pipeline.evaluate(flow, new_flow=True)
        assert findings
        detection = detection_pipeline.snapshot(20)["history"][0]
        event_id = detection["event_id"]
        alert = next(
            row for row in alert_manager.snapshot()
            if event_id in (row.get("related_event_ids") or [])
        )
        incident = next(
            row for row in incident_manager.snapshot()
            if alert["alert_id"] in (row.get("alert_ids") or [])
        )
        case = case_manager.create_case(
            "Runtime graph integration",
            incident_id=incident["incident_id"],
            priority="HIGH",
        )
        case_manager.add_evidence(case["case_id"], "flow", flow["flow_id"], "Observed flow")

        graph = investigation_graph.build_graph(event_id=event_id, depth=6)
        edges = {
            (row["source"], row["target"], row["relation"])
            for row in graph["edges"]
        }
        assert graph["focus_id"] == f"event:{event_id}"
        assert (f"event:{event_id}", f"detection:{detection['detection_id']}", "EVENT_DETECTION") in edges
        assert (f"event:{event_id}", f"alert:{alert['alert_id']}", "EVENT_ALERT") in edges
        assert (f"alert:{alert['alert_id']}", f"incident:{incident['incident_id']}", "ALERT_INCIDENT") in edges
        assert (f"incident:{incident['incident_id']}", f"case:{case['case_id']}", "INCIDENT_CASE") in edges
        assert any(relation == "CASE_EVIDENCE" for _, _, relation in edges)
        assert (f"flow:{flow['flow_id']}", f"event:{event_id}", "FLOW_EVENT") in edges
        assert (f"host:{host_intelligence.get('10.30.0.1')['host_id']}", f"process:{process_info['process_id']}", "HOST_PROCESS") in edges
        node_ids = {row["id"] for row in graph["nodes"]}
        assert all(source in node_ids and target in node_ids for source, target, _ in edges)
    finally:
        state.database_path = old_database_path