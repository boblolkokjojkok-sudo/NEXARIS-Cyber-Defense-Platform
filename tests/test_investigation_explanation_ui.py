from __future__ import annotations

import io
import json
import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6 import QtWidgets

from app.ui.investigation_explanation import (
    DetectionExplanationDialog, ExplanationFetchResult, ExplanationResponse,
    InvestigationExplanationClient,
)
from investigation_explanation import explain_sources
from tests.test_investigation_explanation import sources


class Response(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *_): self.close()


def app():
    return QtWidgets.QApplication.instance() or QtWidgets.QApplication([])


def payload():
    return explain_sources(sources(), object_type="event", object_id="event-1")


def test_typed_client_and_malformed_response():
    calls = []
    def opener(request, timeout):
        calls.append(request.full_url)
        return Response(json.dumps(payload()).encode())
    result = InvestigationExplanationClient("http://example", opener=opener).fetch("event:event-1")
    assert result.response.payload["object"]["id"] == "event:event-1"
    assert calls[0].endswith("event_id=event-1")
    with pytest.raises(ValueError):
        InvestigationExplanationClient("http://example", opener=lambda *_a, **_k: Response(b"{}")).fetch("event:event-1")


def test_client_rejects_unsupported_focus():
    with pytest.raises(ValueError):
        InvestigationExplanationClient("http://example").fetch("flow:1")


def test_dialog_renders_conditions_chain_and_warnings():
    app()
    dialog = DetectionExplanationDialog.__new__(DetectionExplanationDialog)
    # Construct normally with a non-running fake client, then inject result before event processing.
    class Client:
        def fetch(self, _node_id): return ExplanationFetchResult(ExplanationResponse.from_dict(payload()), 3.0)
    dialog = DetectionExplanationDialog("http://example", "event:event-1", client=Client())
    deadline = __import__("time").time() + 2
    while __import__("time").time() < deadline and not dialog._payload:
        app().processEvents()
    assert dialog.conditions.rowCount() == 1
    assert dialog.objects.count() >= 5
    assert "COMPLETE" in dialog.completeness.text()
    dialog.close()
