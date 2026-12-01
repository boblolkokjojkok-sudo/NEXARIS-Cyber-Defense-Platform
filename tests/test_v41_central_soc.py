import central_soc
import sensor_registry


def setup_function():
    central_soc.reset()
    sensor_registry._sensors.clear()


def test_ingest_and_overview():
    sensor_registry.register("s1", "sensor-1", "v41", ["capture"])
    sensor_registry.register("s2", "sensor-2", "v41", ["capture"])
    central_soc.ingest_event("s1", {"event_type": "TEST", "severity": "LOW", "source_ip": "10.0.0.1", "destination_ip": "10.0.0.2"})
    central_soc.ingest_event("s2", {"event_type": "TEST", "severity": "LOW", "source_ip": "10.0.0.1", "destination_ip": "10.0.0.2"})
    o = central_soc.overview()
    assert o["events"] == 2
    assert o["sensor_count"] == 2
    assert central_soc.correlation_window(120)


def test_flow_ingest():
    item = central_soc.ingest_flow("s1", {"flow_id": "f1", "protocol": "TCP", "packets": 2})
    assert item["sensor_id"] == "s1"
    assert central_soc.recent_flows()[0]["flow_id"] == "f1"
