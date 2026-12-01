"""Read-only Investigation Graph panel embedded in Investigation Workspace."""
from __future__ import annotations

import json
from typing import Any

from PySide6 import QtCore, QtGui, QtWidgets

from .investigation_graph_client import GraphFetchResult, GraphRequestWorker, InvestigationGraphClient
from .investigation_graph_models import GraphEdge, GraphPresenter, GraphResponse, navigation_action
from .investigation_graph_view import InvestigationGraphView


class InvestigationGraphPanel(QtWidgets.QWidget):
    navigate_requested = QtCore.Signal(str, str, object)
    timeline_requested = QtCore.Signal(str, str, object)
    explain_requested = QtCore.Signal(str)

    def __init__(self, api_base: str, parent=None, *, client: InvestigationGraphClient | None = None):
        super().__init__(parent)
        self.client = client or InvestigationGraphClient(api_base)
        self.response = GraphResponse.empty()
        self.presenter = GraphPresenter()
        self._worker: GraphRequestWorker | None = None
        self._pending_focus: str | None = None
        self._selected_id: str | None = None
        self._build()
        self._shortcuts()

    def _build(self) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(4, 4, 4, 4)
        root.setSpacing(6)

        toolbar = QtWidgets.QHBoxLayout()
        self.focus_edit = QtWidgets.QLineEdit()
        self.focus_edit.setPlaceholderText("FOCUS ID (event:…, alert:…, host:…)")
        self.focus_edit.setMinimumWidth(250)
        self.focus_edit.returnPressed.connect(self.refresh_graph)
        toolbar.addWidget(self.focus_edit)
        self.depth = QtWidgets.QSpinBox()
        self.depth.setRange(1, 6); self.depth.setValue(3); self.depth.setPrefix("DEPTH ")
        toolbar.addWidget(self.depth)
        self.refresh_button = QtWidgets.QPushButton("REFRESH")
        self.refresh_button.clicked.connect(self.refresh_graph); toolbar.addWidget(self.refresh_button)
        for text, slot in (
            ("FIT", lambda: self.view.fit_graph()),
            ("−", lambda: self.view.zoom_by(1 / 1.2)),
            ("+", lambda: self.view.zoom_by(1.2)),
            ("RESET", lambda: self.view.reset_zoom()),
        ):
            button = QtWidgets.QPushButton(text); button.clicked.connect(slot); toolbar.addWidget(button)
        toolbar.addStretch()
        self.status = QtWidgets.QLabel("● GRAPH READY")
        self.status.setObjectName("graphStatus")
        toolbar.addWidget(self.status)
        self.counts = QtWidgets.QLabel("0 NODES // 0 EDGES")
        self.counts.setObjectName("panelHint"); toolbar.addWidget(self.counts)
        root.addLayout(toolbar)

        filters = QtWidgets.QHBoxLayout()
        self.search_edit = QtWidgets.QLineEdit()
        self.search_edit.setPlaceholderText("SEARCH ID / LABEL / METADATA…")
        self.search_edit.textChanged.connect(self._apply_filters)
        filters.addWidget(self.search_edit, 2)
        self.type_filter = QtWidgets.QComboBox()
        self.type_filter.addItems(["ALL", "packet", "flow", "host", "process", "event", "detection", "alert", "incident", "case", "evidence"])
        self.severity_filter = QtWidgets.QComboBox()
        self.severity_filter.addItems(["ALL", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
        self.relation_filter = QtWidgets.QComboBox()
        self.relation_filter.addItem("ALL")
        self.layout_filter = QtWidgets.QComboBox()
        self.layout_filter.addItems(["hierarchical", "flow-centric", "host-centric", "timeline"])
        for combo in (self.type_filter, self.severity_filter, self.relation_filter, self.layout_filter):
            combo.currentTextChanged.connect(self._apply_filters)
            filters.addWidget(combo)
        self.path_filter = QtWidgets.QComboBox()
        self.path_filter.addItem("PATHS // NONE")
        self.path_filter.currentIndexChanged.connect(self._path_selected)
        filters.addWidget(self.path_filter, 2)
        root.addLayout(filters)

        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)
        self.view = InvestigationGraphView()
        self.view.node_selected.connect(self._node_selected)
        self.view.node_activated.connect(self._node_activated)
        self.view.edge_selected.connect(self._edge_selected)
        split.addWidget(self.view)

        details = QtWidgets.QFrame(); details.setObjectName("graphDetails")
        dl = QtWidgets.QVBoxLayout(details)
        self.detail_title = QtWidgets.QLabel("OBJECT DETAILS"); self.detail_title.setObjectName("panelTitle")
        dl.addWidget(self.detail_title)
        self.identity = QtWidgets.QLabel("Select a node or edge."); self.identity.setWordWrap(True)
        dl.addWidget(self.identity)
        dl.addWidget(QtWidgets.QLabel("RELATED OBJECTS"))
        self.related = QtWidgets.QListWidget()
        self.related.itemDoubleClicked.connect(self._related_activated)
        dl.addWidget(self.related, 1)
        dl.addWidget(QtWidgets.QLabel("METADATA"))
        self.metadata = QtWidgets.QPlainTextEdit(); self.metadata.setReadOnly(True)
        dl.addWidget(self.metadata, 2)
        actions = QtWidgets.QHBoxLayout()
        self.open_button = QtWidgets.QPushButton("OPEN OBJECT")
        self.open_button.clicked.connect(self._open_selected); self.open_button.setEnabled(False)
        actions.addWidget(self.open_button)
        self.focus_button = QtWidgets.QPushButton("FOCUS")
        self.focus_button.clicked.connect(self._focus_selected); self.focus_button.setEnabled(False)
        actions.addWidget(self.focus_button)
        self.timeline_button = QtWidgets.QPushButton("TIMELINE")
        self.timeline_button.clicked.connect(self._timeline_selected); self.timeline_button.setEnabled(False)
        actions.addWidget(self.timeline_button)
        self.why_button = QtWidgets.QPushButton("WHY DETECTED")
        self.why_button.clicked.connect(self._explain_selected); self.why_button.setEnabled(False)
        actions.addWidget(self.why_button)
        dl.addLayout(actions)
        split.addWidget(details)
        split.setSizes([980, 340])
        root.addWidget(split, 1)

        self.warning_box = QtWidgets.QPlainTextEdit()
        self.warning_box.setObjectName("graphWarnings")
        self.warning_box.setReadOnly(True)
        self.warning_box.setMaximumHeight(92)
        self.warning_box.hide()
        root.addWidget(self.warning_box)

    def _shortcuts(self) -> None:
        def shortcut(sequence: str, callback) -> None:
            action = QtGui.QAction(self)
            action.setShortcut(QtGui.QKeySequence(sequence))
            action.setShortcutContext(QtCore.Qt.ShortcutContext.WidgetWithChildrenShortcut)
            action.triggered.connect(callback)
            self.addAction(action)
        shortcut("F", self.view.fit_graph)
        shortcut("R", self.refresh_graph)
        shortcut("Escape", self._clear_selection)
        shortcut("+", lambda: self.view.zoom_by(1.2))
        shortcut("-", lambda: self.view.zoom_by(1 / 1.2))
        shortcut("Ctrl+F", self.search_edit.setFocus)
        shortcut("Return", self._open_selected)

    def set_focus(self, node_id: str | None, depth: int | None = None) -> None:
        self.focus_edit.setText(node_id or "")
        if depth is not None:
            self.depth.setValue(depth)
        self.refresh_graph()

    def set_search_after_load(self, text: str) -> None:
        self.search_edit.setText(text)
        if not self.response.nodes:
            self.refresh_graph()

    @QtCore.Slot()
    def refresh_graph(self) -> None:
        if self._worker and self._worker.isRunning():
            self._pending_focus = self.focus_edit.text().strip() or None
            return
        focus = self.focus_edit.text().strip() or None
        self.status.setText("◌ GRAPH LOADING")
        self.refresh_button.setEnabled(False)
        self._worker = GraphRequestWorker(self.client, focus, self.depth.value(), self)
        self._worker.completed.connect(self._fetch_completed)
        self._worker.failed.connect(self._fetch_failed)
        self._worker.finished.connect(self._worker_finished)
        self._worker.start()

    @QtCore.Slot(object)
    def _fetch_completed(self, result: GraphFetchResult) -> None:
        self.response = result.response
        self.presenter.set_response(self.response)
        self.status.setText(f"● GRAPH READY // {result.capture_status}")
        self.counts.setText(f"{len(self.response.nodes)} NODES // {len(self.response.edges)} EDGES // {result.latency_ms:.0f} ms")
        relations = sorted({edge.relation for edge in self.response.edges})
        current = self.relation_filter.currentText()
        self.relation_filter.blockSignals(True)
        self.relation_filter.clear(); self.relation_filter.addItem("ALL"); self.relation_filter.addItems(relations)
        index = self.relation_filter.findText(current)
        self.relation_filter.setCurrentIndex(max(0, index))
        self.relation_filter.blockSignals(False)
        self.path_filter.blockSignals(True)
        self.path_filter.clear(); self.path_filter.addItem("PATHS // NONE")
        for path in self.response.paths:
            self.path_filter.addItem(" → ".join(path.nodes))
        self.path_filter.blockSignals(False)
        self._render_warnings()
        self._apply_filters()

    @QtCore.Slot(str)
    def _fetch_failed(self, message: str) -> None:
        self.status.setText("● GRAPH OFFLINE / ERROR")
        self.counts.setText("LAST VIEW PRESERVED")
        self.warning_box.setPlainText(f"API_UNAVAILABLE: {message}")
        self.warning_box.show()

    @QtCore.Slot()
    def _worker_finished(self) -> None:
        self.refresh_button.setEnabled(True)
        pending = self._pending_focus
        self._pending_focus = None
        self._worker = None
        if pending is not None and pending != (self.focus_edit.text().strip() or None):
            self.focus_edit.setText(pending or "")
        if pending is not None:
            QtCore.QTimer.singleShot(0, self.refresh_graph)

    def _render_warnings(self) -> None:
        lines = []
        for warning in self.response.warnings:
            detail = warning.message
            if warning.code == "GRAPH_TRUNCATED":
                detail += " The server bounded this read-only snapshot; narrow the focus or reduce breadth."
            suffix = " // ".join(value for value in (warning.object_id, warning.relation) if value)
            lines.append(f"{warning.code}: {detail}" + (f" [{suffix}]" if suffix else ""))
        self.warning_box.setPlainText("\n".join(lines))
        self.warning_box.setVisible(bool(lines))

    def _apply_filters(self) -> None:
        result = self.presenter.filtered(
            node_type=self.type_filter.currentText(),
            severity=self.severity_filter.currentText(),
            relation=self.relation_filter.currentText(),
            text=self.search_edit.text(),
        )
        self.view.set_graph(
            self.response,
            visible_nodes=result.node_ids,
            visible_edges=result.edge_keys,
            layout_mode=self.layout_filter.currentText(),
        )

    def _node_selected(self, node_id: str) -> None:
        node = self.response.node_map.get(node_id)
        if not node:
            return
        self._selected_id = node_id
        self.detail_title.setText(f"{node.type.upper()} // {node.id}")
        self.identity.setText(f"Label: {node.label}\nSeverity: {node.severity}")
        self.metadata.setPlainText(json.dumps(dict(node.metadata), ensure_ascii=False, indent=2, sort_keys=True, default=str))
        self.related.clear()
        for relation, related_id in self.presenter.related(node_id):
            item = QtWidgets.QListWidgetItem(f"{relation}  →  {related_id}")
            item.setData(QtCore.Qt.ItemDataRole.UserRole, related_id)
            self.related.addItem(item)
        self.open_button.setEnabled(navigation_action(node.type) is not None)
        self.focus_button.setEnabled(True)
        self.timeline_button.setEnabled(node.type in {"packet", "flow", "event", "alert", "incident", "case"})
        self.why_button.setEnabled(node.type in {"event", "detection", "alert", "incident"})

    def _edge_selected(self, edge: GraphEdge) -> None:
        self._selected_id = None
        self.detail_title.setText(f"RELATION // {edge.relation}")
        self.identity.setText(f"{edge.source}\n→ {edge.target}")
        self.metadata.setPlainText(json.dumps({"source": edge.source, "target": edge.target, "relation": edge.relation}, indent=2))
        self.related.clear()
        for node_id in (edge.source, edge.target):
            item = QtWidgets.QListWidgetItem(node_id); item.setData(QtCore.Qt.ItemDataRole.UserRole, node_id)
            self.related.addItem(item)
        self.open_button.setEnabled(False); self.focus_button.setEnabled(False); self.timeline_button.setEnabled(False); self.why_button.setEnabled(False)

    def _node_activated(self, node_id: str) -> None:
        self._selected_id = node_id
        self._open_selected()

    def _open_selected(self) -> None:
        node = self.response.node_map.get(self._selected_id or "")
        if node and (action := navigation_action(node.type)):
            self.navigate_requested.emit(action, node.id, dict(node.metadata))

    def _focus_selected(self) -> None:
        if self._selected_id:
            self.focus_edit.setText(self._selected_id)
            self.refresh_graph()

    def _timeline_selected(self) -> None:
        node = self.response.node_map.get(self._selected_id or "")
        if node:
            self.timeline_requested.emit(node.type, node.id, dict(node.metadata))

    def _explain_selected(self) -> None:
        if self._selected_id and self._selected_id.split(":", 1)[0] in {"event", "detection", "alert", "incident"}:
            self.explain_requested.emit(self._selected_id)

    def _related_activated(self, item: QtWidgets.QListWidgetItem) -> None:
        node_id = item.data(QtCore.Qt.ItemDataRole.UserRole)
        if node_id in self.view.node_items:
            self.view.select_node(node_id); self.view.center_node(node_id)

    def _path_selected(self, index: int) -> None:
        if index <= 0:
            self.view.clear_selection_state()
            return
        path = self.response.paths[index - 1]
        self.view.highlight_path(path.nodes, path.relations)

    def _clear_selection(self) -> None:
        self.view.clear_selection_state()
        self._selected_id = None
        self.detail_title.setText("OBJECT DETAILS")
        self.identity.setText("Select a node or edge.")
        self.related.clear(); self.metadata.clear()
        self.open_button.setEnabled(False); self.focus_button.setEnabled(False); self.timeline_button.setEnabled(False); self.why_button.setEnabled(False)

    def shutdown(self) -> None:
        if self._worker and self._worker.isRunning():
            self._worker.requestInterruption()
            self._worker.quit()
            self._worker.wait(2500)
