"""Unified Investigation Timeline 2.0 panel."""
from __future__ import annotations

from datetime import datetime, timezone
import json

from PySide6 import QtCore, QtGui, QtWidgets

from .investigation_timeline_client import (
    InvestigationTimelineClient, TimelineFetchResult, TimelineRequestWorker,
)
from .investigation_timeline_models import TimelineItem, TimelineResponse


class InvestigationTimelinePanel(QtWidgets.QWidget):
    graph_requested = QtCore.Signal(str)
    navigate_requested = QtCore.Signal(str, str, object)
    explain_requested = QtCore.Signal(str)

    def __init__(self, api_base: str, parent=None, *, client=None):
        super().__init__(parent)
        self.client = client or InvestigationTimelineClient(api_base)
        self.response = TimelineResponse.empty()
        self._worker: TimelineRequestWorker | None = None
        self._pending_refresh = False
        self._selected: TimelineItem | None = None
        self._rows: list[TimelineItem] = []
        self._offset = 0
        self._build()

    def _build(self) -> None:
        root = QtWidgets.QVBoxLayout(self); root.setContentsMargins(4, 4, 4, 4); root.setSpacing(6)
        controls = QtWidgets.QHBoxLayout()
        self.start_edit = QtWidgets.QLineEdit(); self.start_edit.setPlaceholderText("START // ISO-8601 OR UNIX")
        self.end_edit = QtWidgets.QLineEdit(); self.end_edit.setPlaceholderText("END // ISO-8601 OR UNIX")
        self.focus_edit = QtWidgets.QLineEdit(); self.focus_edit.setPlaceholderText("FOCUS // event:…")
        for widget in (self.start_edit, self.end_edit, self.focus_edit):
            widget.returnPressed.connect(self.refresh)
            controls.addWidget(widget, 2)
        self.severity = QtWidgets.QComboBox(); self.severity.addItems(["ALL", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
        self.object_type = QtWidgets.QComboBox(); self.object_type.addItems(["ALL", "packet", "flow", "host", "process", "event", "detection", "alert", "incident", "case", "evidence"])
        self.source = QtWidgets.QComboBox(); self.source.addItems(["ALL", "PACKET_BUFFER", "FLOW_ENGINE", "HOST_INTELLIGENCE", "PROCESS_INTELLIGENCE", "SECURITY_EVENTS", "DETECTION_ENGINE", "ALERT_MANAGER", "INCIDENT_MANAGER", "CASE_MANAGER"])
        for combo in (self.severity, self.object_type, self.source):
            combo.currentTextChanged.connect(self._server_filter_changed)
            controls.addWidget(combo)
        self.refresh_button = QtWidgets.QPushButton("REFRESH"); self.refresh_button.clicked.connect(self.refresh); controls.addWidget(self.refresh_button)
        root.addLayout(controls)

        second = QtWidgets.QHBoxLayout()
        self.search = QtWidgets.QLineEdit(); self.search.setPlaceholderText("SEARCH TITLE / SUMMARY / ID / METADATA…")
        self.search.textChanged.connect(self._local_filter); second.addWidget(self.search, 1)
        self.status = QtWidgets.QLabel("● TIMELINE READY"); self.status.setObjectName("timelineStatus"); second.addWidget(self.status)
        self.counts = QtWidgets.QLabel("0 EVENTS"); self.counts.setObjectName("panelHint"); second.addWidget(self.counts)
        root.addLayout(second)

        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)
        self.table = QtWidgets.QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["TIME", "TYPE", "SEVERITY", "TITLE", "SUMMARY", "OBJECT ID", "SOURCE"])
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(4, QtWidgets.QHeaderView.ResizeMode.Stretch)
        for column, width in {0: 170, 1: 86, 2: 76, 3: 150, 5: 175, 6: 145}.items():
            self.table.setColumnWidth(column, width)
        self.table.itemSelectionChanged.connect(self._selected_changed)
        self.table.itemDoubleClicked.connect(lambda *_: self._open_selected())
        split.addWidget(self.table)

        detail = QtWidgets.QFrame(); detail.setObjectName("timelineDetails")
        dl = QtWidgets.QVBoxLayout(detail)
        self.detail_title = QtWidgets.QLabel("TIMELINE EVENT"); self.detail_title.setObjectName("panelTitle"); dl.addWidget(self.detail_title)
        self.identity = QtWidgets.QLabel("Select an event."); self.identity.setWordWrap(True); dl.addWidget(self.identity)
        dl.addWidget(QtWidgets.QLabel("RELATED OBJECTS"))
        self.related = QtWidgets.QListWidget(); self.related.itemDoubleClicked.connect(self._related_open); dl.addWidget(self.related, 1)
        dl.addWidget(QtWidgets.QLabel("METADATA"))
        self.metadata = QtWidgets.QPlainTextEdit(); self.metadata.setReadOnly(True); dl.addWidget(self.metadata, 2)
        actions = QtWidgets.QHBoxLayout()
        self.graph_button = QtWidgets.QPushButton("OPEN GRAPH"); self.graph_button.clicked.connect(self._open_graph); actions.addWidget(self.graph_button)
        self.open_button = QtWidgets.QPushButton("OPEN OBJECT"); self.open_button.clicked.connect(self._open_selected); actions.addWidget(self.open_button)
        self.why_button = QtWidgets.QPushButton("WHY DETECTED"); self.why_button.clicked.connect(self._explain); actions.addWidget(self.why_button)
        dl.addLayout(actions)
        split.addWidget(detail); split.setSizes([980, 360]); root.addWidget(split, 1)

        footer = QtWidgets.QHBoxLayout()
        self.previous = QtWidgets.QPushButton("PREVIOUS"); self.previous.clicked.connect(self._previous); footer.addWidget(self.previous)
        self.next = QtWidgets.QPushButton("NEXT"); self.next.clicked.connect(self._next); footer.addWidget(self.next)
        self.page = QtWidgets.QLabel("OFFSET 0"); footer.addWidget(self.page); footer.addStretch()
        root.addLayout(footer)
        self.warning_box = QtWidgets.QPlainTextEdit(); self.warning_box.setObjectName("graphWarnings"); self.warning_box.setReadOnly(True); self.warning_box.setMaximumHeight(80); self.warning_box.hide()
        root.addWidget(self.warning_box)
        self._update_actions()

    def set_focus(self, focus_id: str | None) -> None:
        self.focus_edit.setText(focus_id or "")
        self._offset = 0
        self.refresh()

    def _parameters(self) -> dict:
        return {
            "start": self.start_edit.text().strip() or None,
            "end": self.end_edit.text().strip() or None,
            "focus_id": self.focus_edit.text().strip() or None,
            "object_type": self.object_type.currentText(),
            "severity": self.severity.currentText(),
            "source": self.source.currentText(),
            "limit": 200,
            "offset": self._offset,
        }

    def _server_filter_changed(self) -> None:
        self._offset = 0
        self.refresh()

    def refresh(self) -> None:
        if self._worker and self._worker.isRunning():
            self._pending_refresh = True
            return
        self.status.setText("◌ TIMELINE LOADING")
        self.refresh_button.setEnabled(False)
        self._worker = TimelineRequestWorker(self.client, self._parameters(), self)
        self._worker.completed.connect(self._loaded)
        self._worker.failed.connect(self._failed)
        self._worker.finished.connect(self._finished)
        self._worker.start()

    def _loaded(self, result: TimelineFetchResult) -> None:
        self.response = result.response
        self.status.setText(f"● TIMELINE READY // {result.latency_ms:.0f} ms")
        pagination = self.response.pagination
        self.counts.setText(f"{pagination.get('returned', 0)} / {pagination.get('total', 0)} EVENTS")
        self.page.setText(f"OFFSET {pagination.get('offset', 0)}")
        self.previous.setEnabled(int(pagination.get("offset", 0)) > 0)
        self.next.setEnabled(bool(pagination.get("has_more")))
        lines = [f"{warning.code}: {warning.message}" for warning in self.response.warnings]
        self.warning_box.setPlainText("\n".join(lines)); self.warning_box.setVisible(bool(lines))
        self._local_filter()

    def _failed(self, message: str) -> None:
        self.status.setText("● API OFFLINE // STALE")
        self.warning_box.setPlainText(f"TIMELINE_SOURCE_UNAVAILABLE: {message}\nLast successful snapshot is preserved.")
        self.warning_box.show()

    def _finished(self) -> None:
        self.refresh_button.setEnabled(True)
        pending = self._pending_refresh
        self._pending_refresh = False
        self._worker = None
        if pending:
            QtCore.QTimer.singleShot(0, self.refresh)

    def _local_filter(self) -> None:
        query = self.search.text().strip().lower()
        severity = self.severity.currentText()
        object_type = self.object_type.currentText()
        source = self.source.currentText()
        rows = []
        for item in self.response.events:
            if severity != "ALL" and item.severity != severity: continue
            if object_type != "ALL" and item.object_type != object_type: continue
            if source != "ALL" and item.source != source: continue
            haystack = " ".join((item.title, item.summary, item.object_id, json.dumps(dict(item.metadata), ensure_ascii=False, default=str))).lower()
            if query and query not in haystack: continue
            rows.append(item)
        self._rows = rows
        self.table.setRowCount(len(rows))
        for index, item in enumerate(rows):
            try:
                display_time = datetime.fromtimestamp(item.timestamp_epoch, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            except (ValueError, OSError, OverflowError):
                display_time = item.timestamp
            values = (display_time, item.object_type.upper(), item.severity, item.title, item.summary, item.object_id, item.source)
            for column, value in enumerate(values):
                self.table.setItem(index, column, QtWidgets.QTableWidgetItem(str(value)))
        if not rows:
            self.detail_title.setText("NO TIMELINE DATA")
            self.identity.setText("No events match the current range and filters.")
            self._selected = None; self.related.clear(); self.metadata.clear(); self._update_actions()

    def _selected_changed(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._rows):
            return
        item = self._rows[row]; self._selected = item
        self.detail_title.setText(f"{item.object_type.upper()} // {item.title}")
        self.identity.setText(
            f"Timestamp: {item.timestamp}\nObject: {item.object_id}\n"
            f"Severity: {item.severity}\nSource: {item.source}\nSummary: {item.summary}"
        )
        self.related.clear()
        for related in item.related_objects:
            entry = QtWidgets.QListWidgetItem(f"{related.relation} // {related.object_id} // {related.direction}")
            entry.setData(QtCore.Qt.ItemDataRole.UserRole, related.object_id)
            self.related.addItem(entry)
        self.metadata.setPlainText(json.dumps(dict(item.metadata), ensure_ascii=False, indent=2, sort_keys=True, default=str))
        self._update_actions()

    def _update_actions(self) -> None:
        selected = self._selected
        self.graph_button.setEnabled(selected is not None)
        self.open_button.setEnabled(selected is not None)
        self.why_button.setEnabled(bool(selected and selected.object_type in {"event", "detection", "alert", "incident"}))

    def _open_graph(self) -> None:
        if self._selected:
            self.graph_requested.emit(self._selected.object_id)

    def _explain(self) -> None:
        if self._selected and self._selected.object_type in {"event", "detection", "alert", "incident"}:
            self.explain_requested.emit(self._selected.object_id)

    def _open_selected(self) -> None:
        if not self._selected:
            return
        if self._selected.object_type == "detection":
            self.explain_requested.emit(self._selected.object_id)
            return
        action = {
            "packet": "packet_inspector", "flow": "flow_investigation",
            "host": "host_explorer", "process": "process_details",
            "event": "event_investigation", "alert": "alert_investigation",
            "incident": "incident_investigation", "case": "case_manager",
            "evidence": "evidence_graph",
        }.get(self._selected.object_type)
        if action:
            self.navigate_requested.emit(action, self._selected.object_id, dict(self._selected.metadata))

    def _related_open(self, item: QtWidgets.QListWidgetItem) -> None:
        object_id = str(item.data(QtCore.Qt.ItemDataRole.UserRole) or "")
        if object_id:
            self.graph_requested.emit(object_id)

    def _previous(self) -> None:
        self._offset = max(0, self._offset - 200); self.refresh()

    def _next(self) -> None:
        self._offset += 200; self.refresh()

    def shutdown(self) -> None:
        if self._worker and self._worker.isRunning():
            self._worker.quit(); self._worker.wait(3000)
