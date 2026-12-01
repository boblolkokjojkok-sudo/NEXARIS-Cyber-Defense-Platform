from __future__ import annotations

import io
import json

import pytest

from app.ui.investigation_graph_client import InvestigationGraphClient


class Response(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *_): self.close()


def graph_payload():
    return {"nodes": [], "edges": [], "focus_id": None, "paths": [], "warnings": []}


def test_client_uses_read_only_graph_and_reports_capture():
    calls = []
    def opener(request, timeout):
        calls.append((request.full_url, request.get_method(), timeout))
        value = {"capture_status": "CAPTURING"} if request.full_url.endswith("/api/v1/dashboard") else graph_payload()
        return Response(json.dumps(value).encode())
    result = InvestigationGraphClient("http://example", opener=opener).fetch(focus_id="event:1", depth=99)
    assert result.capture_status == "CAPTURING"
    assert "focus_id=event%3A1" in calls[0][0] and "depth=6" in calls[0][0]
    assert {method for _, method, _ in calls} == {"GET"}


def test_client_preserves_graph_when_dashboard_unavailable():
    count = 0
    def opener(request, timeout):
        nonlocal count
        count += 1
        if count == 2:
            raise OSError("offline")
        return Response(json.dumps(graph_payload()).encode())
    assert InvestigationGraphClient("http://example", opener=opener).fetch().capture_status == "LAST_SNAPSHOT"


def test_client_rejects_invalid_response():
    def opener(request, timeout):
        return Response(b"[]")
    with pytest.raises(ValueError):
        InvestigationGraphClient("http://example", opener=opener).fetch()
