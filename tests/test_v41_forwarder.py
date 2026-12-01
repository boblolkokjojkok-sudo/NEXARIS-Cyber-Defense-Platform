import central_forwarder


def test_forwarder_disabled_is_noop(monkeypatch):
    monkeypatch.setattr(central_forwarder, "_settings", lambda: {"forward_events": False})
    assert central_forwarder.publish_event({"event_type": "TEST"}) is False
