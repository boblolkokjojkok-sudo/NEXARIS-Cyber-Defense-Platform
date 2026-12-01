from __future__ import annotations

import io
import json
import os
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6 import QtWidgets

from app.ui.investigation_timeline_client import (
    InvestigationTimelineClient, TimelineFetchResult,
)
from app.ui.investigation_timeline_models import TimelineResponse
from app.ui.investigation_timeline_panel import InvestigationTimelinePanel
from investigation_timeline import project_timeline
from tests.test_investigation_timeline import timeline_sources


class Response(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *_): self.close()


def app():
    return QtWidgets.QApplication.instance() or QtWidgets.QApplication([])


def payload():
    return project_timeline(timeline_sources(), limit=1000)


def test_typed_client_is_get_only_and_validates_contract():
    calls = []
    def opener(request, timeout):
        calls.append((request.full_url, request.get_method()))
        return Response(json.dumps(payload()).encode())
    result = InvestigationTimelineClient("http://example", opener=opener).fetch(focus_id="event:event-1", limit=100)
    assert result.response.events
    assert calls[0][1] == "GET"
    assert "focus_id=event%3Aevent-1" in calls[0][0]
    with pytest.raises(ValueError):
        InvestigationTimelineClient("http://example", opener=lambda *_a, **_k: Response(b"{}")).fetch()


def test_response_rejects_unsorted_and_duplicate_events():
    raw = payload()
    raw["events"] = list(reversed(raw["events"]))
    with pytest.raises(ValueError):
        TimelineResponse.from_dict(raw)
    raw = payload(); raw["events"].append(dict(raw["events"][0]))
    with pytest.raises(ValueError):
        TimelineResponse.from_dict(raw)


def test_panel_renders_details_search_and_navigation():
    app()
    panel = InvestigationTimelinePanel("http://example")
    panel._loaded(TimelineFetchResult(TimelineResponse.from_dict(payload()), 4.0))
    assert panel.table.rowCount() == len(payload()["events"])
    event_row = next(i for i, item in enumerate(panel._rows) if item.object_type == "event")
    panel.table.selectRow(event_row); app().processEvents()
    assert "event:event-1" in panel.identity.text()
    assert panel.why_button.isEnabled()
    graph, explain, navigate = [], [], []
    panel.graph_requested.connect(graph.append)
    panel.explain_requested.connect(explain.append)
    panel.navigate_requested.connect(lambda *args: navigate.append(args))
    panel._open_graph(); panel._explain(); panel._open_selected()
    assert graph == ["event:event-1"]
    assert explain == ["event:event-1"]
    assert navigate[0][0] == "event_investigation"
    panel.search.setText("no-result"); app().processEvents()
    assert panel.table.rowCount() == 0
    assert panel.detail_title.text() == "NO TIMELINE DATA"


def test_worker_refresh_coalesces_and_shutdown():
    app()
    class Client:
        def fetch(self, **_parameters):
            time.sleep(0.05)
            return TimelineFetchResult(TimelineResponse.from_dict(payload()), 50.0)
    panel = InvestigationTimelinePanel("http://example", client=Client())
    panel.refresh(); first = panel._worker
    panel.refresh()
    assert panel._worker is first
    assert panel._pending_refresh
    deadline = time.time() + 2
    while time.time() < deadline and (panel._worker or panel._pending_refresh):
        app().processEvents(); time.sleep(0.01)
    panel.shutdown()
    assert panel._worker is None or not panel._worker.isRunning()


def test_offline_state_preserves_snapshot():
    app()
    panel = InvestigationTimelinePanel("http://example")
    panel._loaded(TimelineFetchResult(TimelineResponse.from_dict(payload()), 4.0))
    previous = panel.table.rowCount()
    panel._failed("timeout")
    assert "OFFLINE" in panel.status.text() and "STALE" in panel.status.text()
    assert panel.table.rowCount() == previous
