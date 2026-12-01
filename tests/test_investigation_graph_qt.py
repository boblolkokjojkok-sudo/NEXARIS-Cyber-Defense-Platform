from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6 import QtWidgets

from app.ui.investigation_graph_client import GraphFetchResult
from app.ui.investigation_graph_models import GraphResponse
from app.ui.investigation_graph_panel import InvestigationGraphPanel
from app.ui.investigation_graph_view import InvestigationGraphView


def app():
    return QtWidgets.QApplication.instance() or QtWidgets.QApplication([])


def response():
    return GraphResponse.from_dict({
        "nodes": [
            {"id": "event:e1", "type": "event", "label": "Suspicious event", "metadata": {"ip": "10.0.0.1"}, "severity": "HIGH"},
            {"id": "alert:a1", "type": "alert", "label": "Alert", "metadata": {}, "severity": "CRITICAL"},
        ],
        "edges": [{"source": "event:e1", "target": "alert:a1", "relation": "EVENT_ALERT"}],
        "focus_id": "event:e1",
        "paths": [{"nodes": ["event:e1", "alert:a1"], "relations": ["EVENT_ALERT"]}],
        "warnings": [{"code": "GRAPH_TRUNCATED", "message": "limit reached"}],
    })


def test_view_renders_selects_edges_and_paths():
    app()
    view = InvestigationGraphView()
    graph = response()
    view.set_graph(graph)
    assert set(view.node_items) == {"event:e1", "alert:a1"}
    assert len(view.edge_items) == 1
    view.select_node("alert:a1")
    assert view.node_items["alert:a1"].isSelected()
    key = next(iter(view.edge_items))
    view.select_edge(key)
    assert view.edge_items[key].isSelected()
    view.highlight_path(graph.paths[0].nodes, graph.paths[0].relations)
    assert view.edge_items[key].is_path


def test_panel_details_filters_warnings_and_navigation():
    app()
    panel = InvestigationGraphPanel("http://127.0.0.1:1")
    panel._fetch_completed(GraphFetchResult(response(), "IDLE", 4.5))
    assert panel.view.node_items
    assert panel.warning_box.isVisibleTo(panel) or not panel.warning_box.isHidden()
    panel.view.select_node("event:e1")
    assert "event:e1" in panel.detail_title.text().lower()
    panel.search_edit.setText("no match")
    assert not panel.view.node_items
    panel.search_edit.clear()
    seen = []
    panel.navigate_requested.connect(lambda *args: seen.append(args))
    panel.view.select_node("event:e1")
    panel._open_selected()
    assert seen[0][0] == "event_investigation"
    explained = []
    panel.explain_requested.connect(explained.append)
    panel.view.select_node("event:e1")
    assert panel.why_button.isEnabled()
    panel._explain_selected()
    assert explained == ["event:e1"]


def test_view_handles_empty_graph():
    app()
    view = InvestigationGraphView()
    view.set_graph(GraphResponse.empty())
    assert view.node_items == {}
    assert view.scene().items()
