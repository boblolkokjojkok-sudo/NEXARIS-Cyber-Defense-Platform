import time
import state
import flow_engine
import config_manager

def test_config_v42():
    cfg=config_manager.load_config()
    assert cfg["config_version"] == 13
    assert cfg["capture_pipeline"]["enabled"] is True
    assert cfg["flow_gc"]["idle_timeout_seconds"] >= 1

def test_sensor_scoped_flow_id():
    state.sensor_id="sensor-A"
    a=flow_engine.flow_id_from_key((('10.0.0.1',1),('10.0.0.2',2),'TCP'), state.sensor_id)
    state.sensor_id="sensor-B"
    b=flow_engine.flow_id_from_key((('10.0.0.1',1),('10.0.0.2',2),'TCP'), state.sensor_id)
    assert a != b
    assert a.startswith("sensor-A:")
    assert b.startswith("sensor-B:")

def test_flow_gc():
    state.flows.clear()
    state.connections.clear()
    state.tcp_connections.clear()
    state.flows[("stale",)]={"last_seen":100.0}
    state.flows[("fresh",)]={"last_seen":200.0}
    removed=flow_engine.cleanup_stale(idle_timeout=50, now=200)
    assert removed == 1
    assert ("stale",) not in state.flows
    assert ("fresh",) in state.flows
