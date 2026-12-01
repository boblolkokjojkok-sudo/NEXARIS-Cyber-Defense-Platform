"""NEXARIS Investigation Workspace 1.0.

Read-only SOC investigation view: Flow -> Event -> Alert -> Incident -> Packet.
"""
from __future__ import annotations

import json
import logging
import urllib.parse

from PySide6 import QtCore, QtWidgets

from .investigation_graph_client import JsonRequestWorker
from .investigation_graph_panel import InvestigationGraphPanel
from .investigation_timeline_panel import InvestigationTimelinePanel


LOGGER = logging.getLogger(__name__)


class InvestigationWorkspaceDialog(QtWidgets.QDialog):
    def __init__(self, api_base: str, parent=None, *, focus="flows", context=None):
        super().__init__(parent)
        self.api_base = api_base.rstrip("/")
        self.focus = focus
        self.context = dict(context or {})
        self._data = {}
        self._rows = []
        self._selected_object_ref: str | None = None
        self._context_worker: JsonRequestWorker | None = None
        self._lifecycle_worker: JsonRequestWorker | None = None
        self._attack_path_worker: JsonRequestWorker | None = None
        self._origin_worker: JsonRequestWorker | None = None
        self._build()
        if self.focus in {"graph", "timeline", "path", "origin"}:
            self.tabs.setCurrentWidget(self.graph_panel if self.focus == "graph" else self.timeline_panel)
            self._focused_once = True
            if self.focus == "timeline":
                QtCore.QTimer.singleShot(0, lambda: self.timeline_panel.set_focus(self._context_focus_id()))
            elif self.focus in {"path", "origin"}:
                QtCore.QTimer.singleShot(0, self._load_path_analysis)
            elif self.context.get("search"):
                QtCore.QTimer.singleShot(0, lambda: self.graph_panel.set_search_after_load(str(self.context["search"])))
            else:
                QtCore.QTimer.singleShot(
                    0,
                    lambda: self.graph_panel.set_focus(self.context.get("focus_id"), self.context.get("depth", 3)),
                )
        self._timer = QtCore.QTimer(self)
        self._timer.setInterval(1500)
        self._timer.timeout.connect(self.refresh)
        self._timer.start()
        self.refresh()

    def _build(self):
        self.setWindowTitle("NEXARIS // INVESTIGATION WORKSPACE 1.0")
        self.resize(1360, 820)
        self.setMinimumSize(1050, 680)
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(8)

        head = QtWidgets.QHBoxLayout()
        title = QtWidgets.QLabel("INVESTIGATION WORKSPACE")
        title.setObjectName("pageTitle")
        head.addWidget(title)
        hint = QtWidgets.QLabel("read-only correlation // event → alert → flow → packet")
        hint.setObjectName("panelHint")
        head.addWidget(hint)
        head.addStretch()
        self.status = QtWidgets.QLabel("● CONNECTING")
        self.status.setObjectName("topStatus")
        head.addWidget(self.status)
        root.addLayout(head)

        self.selection_label = QtWidgets.QLabel("NO INVESTIGATION SCOPE SELECTED")
        self.selection_label.setObjectName("panelHint")
        root.addWidget(self.selection_label)

        tabs = QtWidgets.QTabWidget()
        self.tabs = tabs
        self.flow_tab = self._table_tab(["FLOW ID", "PROTO", "SOURCE", "DESTINATION", "PACKETS", "BYTES", "STATE", "DURATION"])
        self.event_tab = self._table_tab(["TIME", "TYPE", "SEVERITY", "ENTITY", "DESCRIPTION"])
        self.alert_tab = self._table_tab(["TIME", "ALERT", "SEVERITY", "STATUS", "ENTITY", "RISK"])
        self.incident_tab = self._table_tab(["UPDATED", "INCIDENT", "SEVERITY", "STATUS", "TITLE", "RISK"])
        self.packet_tab = self._table_tab(["ID", "TIME", "DIR", "PROTO", "SOURCE", "DESTINATION", "BYTES"])
        self.timeline_panel = InvestigationTimelinePanel(self.api_base, self)
        self.timeline_panel.graph_requested.connect(self.focus_graph)
        self.timeline_panel.navigate_requested.connect(self._graph_navigate)
        self.timeline_panel.explain_requested.connect(self.open_explanation)
        tabs.addTab(self.flow_tab[0], "FLOWS")
        tabs.addTab(self.event_tab[0], "EVENTS")
        tabs.addTab(self.alert_tab[0], "ALERTS")
        tabs.addTab(self.incident_tab[0], "INCIDENTS")
        tabs.addTab(self.packet_tab[0], "PACKETS")
        tabs.addTab(self.timeline_panel, "TIMELINE")
        self.graph_panel = InvestigationGraphPanel(self.api_base, self)
        self.graph_panel.navigate_requested.connect(self._graph_navigate)
        self.graph_panel.timeline_requested.connect(self._graph_timeline)
        self.graph_panel.explain_requested.connect(self.open_explanation)
        self.lifecycle_tab = self._lifecycle_tab()
        tabs.addTab(self.lifecycle_tab, "LIFECYCLE")
        self.path_analysis_tab = self._path_analysis_tab()
        tabs.addTab(self.path_analysis_tab, "PATH / ORIGIN")
        tabs.addTab(self.graph_panel, "GRAPH")
        root.addWidget(tabs, 1)

        detail = QtWidgets.QFrame()
        detail.setObjectName("panelCard")
        dl = QtWidgets.QVBoxLayout(detail)
        dl.setContentsMargins(8, 8, 8, 8)
        dh = QtWidgets.QHBoxLayout()
        self.detail_title = QtWidgets.QLabel("SELECTION DETAILS")
        self.detail_title.setObjectName("panelTitle")
        dh.addWidget(self.detail_title)
        dh.addStretch()
        self.open_packet = QtWidgets.QPushButton("OPEN PACKET INSPECTOR")
        self.open_packet.clicked.connect(self._open_packet_inspector)
        self.open_packet.setEnabled(False)
        dh.addWidget(self.open_packet)
        self.show_graph = QtWidgets.QPushButton("SHOW IN GRAPH")
        self.show_graph.clicked.connect(self._show_selected_in_graph)
        self.show_graph.setEnabled(False)
        dh.addWidget(self.show_graph)
        self.why_detected = QtWidgets.QPushButton("WHY DETECTED")
        self.why_detected.clicked.connect(lambda: self.open_explanation(self._selected_object_ref))
        self.why_detected.setEnabled(False)
        dh.addWidget(self.why_detected)
        self.copy = QtWidgets.QPushButton("COPY JSON")
        self.copy.clicked.connect(self._copy)
        dh.addWidget(self.copy)
        dl.addLayout(dh)
        self.detail = QtWidgets.QPlainTextEdit()
        self.detail.setReadOnly(True)
        dl.addWidget(self.detail, 1)
        root.addWidget(detail, 1)

        self._wire(self.flow_tab[0], self._flow_selected)
        self._wire(self.event_tab[0], self._event_selected)
        self._wire(self.alert_tab[0], self._alert_selected)
        self._wire(self.incident_tab[0], self._incident_selected)
        self._wire(self.packet_tab[0], self._packet_selected)

    def _path_analysis_tab(self):
        frame = QtWidgets.QFrame()
        frame.setObjectName("panelCard")
        layout = QtWidgets.QVBoxLayout(frame)
        layout.setContentsMargins(8, 8, 8, 8)
        self.path_status = QtWidgets.QLabel("SELECT AN INVESTIGATION OBJECT")
        self.path_status.setObjectName("panelHint")
        layout.addWidget(self.path_status)
        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Vertical)

        attack_box = QtWidgets.QFrame(); attack_layout = QtWidgets.QVBoxLayout(attack_box)
        attack_layout.addWidget(QtWidgets.QLabel("ATTACK PATH — OBSERVED GRAPH RELATIONSHIPS"))
        self.attack_path_table = QtWidgets.QTableWidget(0, 4)
        self.attack_path_table.setHorizontalHeaderLabels(["PATH", "STAGE", "OBJECTS", "EVIDENCE"])
        self.attack_path_table.verticalHeader().setVisible(False)
        self.attack_path_table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.attack_path_table.horizontalHeader().setStretchLastSection(True)
        attack_layout.addWidget(self.attack_path_table)
        split.addWidget(attack_box)

        origin_box = QtWidgets.QFrame(); origin_layout = QtWidgets.QVBoxLayout(origin_box)
        origin_layout.addWidget(QtWidgets.QLabel("ORIGIN ANALYSIS — CANDIDATE UPSTREAM ROOTS"))
        self.origin_table = QtWidgets.QTableWidget(0, 4)
        self.origin_table.setHorizontalHeaderLabels(["ORIGIN", "TYPE", "PATH LENGTH", "ATTRIBUTION"])
        self.origin_table.verticalHeader().setVisible(False)
        self.origin_table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.origin_table.horizontalHeader().setStretchLastSection(True)
        origin_layout.addWidget(self.origin_table)
        split.addWidget(origin_box)
        layout.addWidget(split, 1)
        return frame

    def _lifecycle_tab(self):
        frame = QtWidgets.QFrame()
        frame.setObjectName("panelCard")
        layout = QtWidgets.QVBoxLayout(frame)
        layout.setContentsMargins(8, 8, 8, 8)
        self.lifecycle_status = QtWidgets.QLabel("SELECT EVENT / DETECTION / ALERT / INCIDENT / CASE")
        self.lifecycle_status.setObjectName("panelHint")
        layout.addWidget(self.lifecycle_status)
        self.lifecycle_table = QtWidgets.QTableWidget(0, 5)
        self.lifecycle_table.setHorizontalHeaderLabels(["OBJECT", "ID", "SEVERITY", "SOURCE", "TIMESTAMP"])
        self.lifecycle_table.verticalHeader().setVisible(False)
        self.lifecycle_table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.lifecycle_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.lifecycle_table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.lifecycle_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.lifecycle_table, 1)
        return frame

    def _table_tab(self, headers):
        frame = QtWidgets.QFrame()
        frame.setObjectName("panelCard")
        layout = QtWidgets.QVBoxLayout(frame)
        layout.setContentsMargins(6, 6, 6, 6)
        table = QtWidgets.QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.verticalHeader().setVisible(False)
        table.setAlternatingRowColors(True)
        table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(table, 1)
        return frame, table

    @staticmethod
    def _wire(frame, callback):
        frame.layout().itemAt(0).widget().itemSelectionChanged.connect(callback)

    @property
    def _flow_table(self): return self.flow_tab[0].layout().itemAt(0).widget()
    @property
    def _event_table(self): return self.event_tab[0].layout().itemAt(0).widget()
    @property
    def _alert_table(self): return self.alert_tab[0].layout().itemAt(0).widget()
    @property
    def _incident_table(self): return self.incident_tab[0].layout().itemAt(0).widget()
    @property
    def _packet_table(self): return self.packet_tab[0].layout().itemAt(0).widget()
    def _url(self, params=None):
        url = self.api_base + "/api/v1/investigation/context"
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v not in (None, "", "ALL")})
        return url

    def refresh(self):
        if self.tabs.currentWidget() in {self.graph_panel, self.timeline_panel, self.lifecycle_tab, self.path_analysis_tab}:
            return
        if self._context_worker and self._context_worker.isRunning():
            return
        self._context_worker = JsonRequestWorker(self._url({**self.context, "limit": 250}), parent=self)
        self._context_worker.completed.connect(self._context_loaded)
        self._context_worker.failed.connect(self._context_failed)
        self._context_worker.finished.connect(lambda: setattr(self, "_context_worker", None))
        self._context_worker.start()

    def _context_loaded(self, data):
        if not isinstance(data, dict):
            self._context_failed("invalid investigation response")
            return
        self._data = data
        self._populate(data)
        self.status.setText("● LIVE // CORRELATED")

    def _context_failed(self, message):
        self.status.setText("● API OFFLINE")
        self.detail.setPlainText(f"Investigation API unavailable:\n{message}")

    def _populate(self, data):
        selection = data.get("selection") or {}
        src = selection.get("source") or {}
        dst = selection.get("destination") or {}
        proto = selection.get("protocol") or "—"
        self.selection_label.setText(
            f"SCOPE  {src.get('ip') or 'ANY'}:{src.get('port') or '—'}  ↔  "
            f"{dst.get('ip') or 'ANY'}:{dst.get('port') or '—'}  //  {proto}"
        )
        self._fill(self._flow_table, [
            [f.get("flow_id", "—"), f.get("protocol", "—"), f"{f.get('src_ip','—')}:{f.get('src_port','—')}",
             f"{f.get('dst_ip','—')}:{f.get('dst_port','—')}", f.get("packets", 0), f.get("bytes", 0), f.get("state", "—"), f"{float(f.get('duration',0) or 0):.1f}s"]
            for f in data.get("flows", [])
        ])
        self._fill(self._event_table, [
            [e.get("timestamp", "—"), e.get("event_type", "—"), str(e.get("severity", "INFO")).upper(),
             f"{e.get('source_ip','—')} → {e.get('destination_ip','—')}", e.get("description", "—")]
            for e in data.get("events", [])
        ])
        self._fill(self._alert_table, [
            [self._time(a.get("updated_at", a.get("created_at"))), a.get("event_type", "—"), str(a.get("severity", "INFO")).upper(),
             a.get("status", "—"), f"{a.get('source_ip','—')} → {a.get('destination_ip','—')}", f"{a.get('risk_label','INFO')} {a.get('risk_score',0)}/100"]
            for a in data.get("alerts", [])
        ])
        self._fill(self._incident_table, [
            [self._time(i.get("updated_at", i.get("created_at"))), i.get("incident_id", "—"), str(i.get("severity", "INFO")).upper(),
             i.get("status", "—"), i.get("title", "—"), f"{i.get('risk_label','INFO')} {i.get('risk_score',0)}/100"]
            for i in data.get("incidents", [])
        ])
        self._fill(self._packet_table, [
            [p.get("packet_id", "—"), p.get("timestamp", "—"), p.get("direction", "—"), p.get("protocol", "—"),
             f"{p.get('src_ip','—')}:{p.get('src_port','—')}", f"{p.get('dst_ip','—')}:{p.get('dst_port','—')}", p.get("size", 0)]
            for p in data.get("packets", [])
        ])
        self.open_packet.setEnabled(bool(data.get("packets")))

        # Start on the requested investigation dimension only on first load.
        if not getattr(self, "_focused_once", False):
            index = {"flows": 0, "events": 1, "alerts": 2, "incidents": 3, "packets": 4, "timeline": 5, "lifecycle": 6, "path": 7, "origin": 7, "graph": 8}.get(self.focus, 0)
            self.tabs.setCurrentIndex(index)
            self._focused_once = True
            if index == 8:
                if self.context.get("search"):
                    self.graph_panel.set_search_after_load(str(self.context["search"]))
                else:
                    self.graph_panel.set_focus(self.context.get("focus_id"), self.context.get("depth", 3))
            elif index == 5:
                self.timeline_panel.set_focus(self._context_focus_id())
            elif index == 6:
                focus_id = self._context_focus_id()
                if focus_id and ":" in focus_id:
                    object_type, object_id = focus_id.split(":", 1)
                    self._set_object_ref(object_type, object_id)
                self._load_lifecycle()
            elif index == 7:
                focus_id = self._context_focus_id()
                if focus_id and ":" in focus_id:
                    object_type, object_id = focus_id.split(":", 1)
                    self._set_object_ref(object_type, object_id)
                self._load_path_analysis()

    @staticmethod
    def _fill(table, rows):
        table.setUpdatesEnabled(False)
        table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, value in enumerate(row):
                table.setItem(r, c, QtWidgets.QTableWidgetItem(str(value)))
        table.setUpdatesEnabled(True)

    @staticmethod
    def _time(value):
        try:
            from datetime import datetime
            return datetime.fromtimestamp(float(value)).strftime("%H:%M:%S")
        except Exception:
            return str(value or "—")

    def _selected(self, table, rows):
        items = table.selectedItems()
        if not items:
            return None
        idx = items[0].row()
        return rows[idx] if 0 <= idx < len(rows) else None

    def _flow_selected(self):
        items = self._flow_table.selectedItems()
        if not items: return
        row = items[0].row()
        rows = self._data.get("flows", [])
        if row < len(rows):
            flow = rows[row]
            self.detail_title.setText(f"FLOW // {flow.get('flow_id','—')}")
            self.detail.setPlainText(json.dumps(flow, ensure_ascii=False, indent=2, default=str))
            self.open_packet.setEnabled(True)
            self._set_object_ref("flow", flow.get("flow_id"))

    def _event_selected(self):
        items = self._event_table.selectedItems()
        if not items: return
        row = items[0].row(); rows = self._data.get("events", [])
        if row < len(rows): self._show_object("EVENT", rows[row], "event", "event_id")

    def _alert_selected(self):
        items = self._alert_table.selectedItems()
        if not items: return
        row = items[0].row(); rows = self._data.get("alerts", [])
        if row < len(rows): self._show_object("ALERT", rows[row], "alert", "alert_id")

    def _incident_selected(self):
        items = self._incident_table.selectedItems()
        if not items: return
        row = items[0].row(); rows = self._data.get("incidents", [])
        if row < len(rows): self._show_object("INCIDENT", rows[row], "incident", "incident_id")

    def _packet_selected(self):
        items = self._packet_table.selectedItems()
        if not items: return
        row = items[0].row(); rows = self._data.get("packets", [])
        if row < len(rows): self._show_object("PACKET", rows[row], "packet", "packet_id")

    def _load_path_analysis(self, object_type=None, object_id=None):
        object_type = object_type or (self._selected_object_ref.split(":", 1)[0] if self._selected_object_ref and ":" in self._selected_object_ref else None)
        object_id = object_id or (self._selected_object_ref.split(":", 1)[1] if self._selected_object_ref and ":" in self._selected_object_ref else None)
        if not object_type or not object_id:
            self.path_status.setText("SELECT AN INVESTIGATION OBJECT")
            self.attack_path_table.setRowCount(0); self.origin_table.setRowCount(0)
            return
        if self._attack_path_worker and self._attack_path_worker.isRunning():
            return
        self.path_status.setText(f"● LOADING // {object_type.upper()}:{object_id}")
        query = urllib.parse.urlencode({"object_type": object_type, "object_id": object_id, "depth": 6})
        self._attack_path_worker = JsonRequestWorker(self.api_base + "/api/v1/investigation/attack-path?" + query, parent=self)
        self._attack_path_worker.completed.connect(self._attack_path_loaded)
        self._attack_path_worker.failed.connect(lambda message: self.path_status.setText(f"● ATTACK PATH UNAVAILABLE // {message}"))
        self._attack_path_worker.finished.connect(lambda: setattr(self, "_attack_path_worker", None))
        self._attack_path_worker.start()

        if self._origin_worker and self._origin_worker.isRunning():
            return
        self._origin_worker = JsonRequestWorker(self.api_base + "/api/v1/investigation/origin-analysis?" + query, parent=self)
        self._origin_worker.completed.connect(self._origin_loaded)
        self._origin_worker.failed.connect(lambda message: self.path_status.setText(f"● ORIGIN ANALYSIS UNAVAILABLE // {message}"))
        self._origin_worker.finished.connect(lambda: setattr(self, "_origin_worker", None))
        self._origin_worker.start()

    def _attack_path_loaded(self, data):
        if not isinstance(data, dict):
            return
        rows = []
        for item in data.get("paths") or []:
            rows.append([item.get("path_id", "—"), item.get("stage", "—"), len(item.get("nodes") or []), item.get("evidence_status", "UNKNOWN")])
        self._fill(self.attack_path_table, rows)
        self.path_status.setText(f"● ATTACK PATH READY // {len(rows)} PATHS")

    def _origin_loaded(self, data):
        if not isinstance(data, dict):
            return
        rows = []
        for item in data.get("candidates") or []:
            rows.append([item.get("origin_id", "—"), item.get("origin_type", "—"), len(item.get("path") or []), item.get("attribution", "UNKNOWN")])
        self._fill(self.origin_table, rows)
        warnings = len(data.get("warnings") or [])
        self.path_status.setText(f"● PATH / ORIGIN READY // {self.attack_path_table.rowCount()} PATHS // {len(rows)} ORIGINS // {warnings} WARNINGS")

    def _load_lifecycle(self, object_type=None, object_id=None):
        object_type = object_type or (self._selected_object_ref.split(":", 1)[0] if self._selected_object_ref and ":" in self._selected_object_ref else None)
        object_id = object_id or (self._selected_object_ref.split(":", 1)[1] if self._selected_object_ref and ":" in self._selected_object_ref else None)
        if object_type not in {"event", "detection", "alert", "incident", "case", "evidence"} or not object_id:
            self.lifecycle_status.setText("SELECT EVENT / DETECTION / ALERT / INCIDENT / CASE")
            self.lifecycle_table.setRowCount(0)
            return
        if self._lifecycle_worker and self._lifecycle_worker.isRunning():
            return
        self.lifecycle_status.setText(f"● LOADING // {object_type.upper()}:{object_id}")
        url = self.api_base + "/api/v1/investigation/lifecycle?" + urllib.parse.urlencode({
            "object_type": object_type, "object_id": object_id,
        })
        self._lifecycle_worker = JsonRequestWorker(url, parent=self)
        self._lifecycle_worker.completed.connect(self._lifecycle_loaded)
        self._lifecycle_worker.failed.connect(lambda message: self.lifecycle_status.setText(f"● UNAVAILABLE // {message}"))
        self._lifecycle_worker.finished.connect(lambda: setattr(self, "_lifecycle_worker", None))
        self._lifecycle_worker.start()

    def _lifecycle_loaded(self, data):
        if not isinstance(data, dict):
            self.lifecycle_status.setText("● INVALID DATA")
            return
        completeness = data.get("completeness", "UNAVAILABLE")
        warnings = data.get("warnings") or []
        self.lifecycle_status.setText(
            f"● {completeness} // {len(data.get('chain') or [])} OBJECTS // {len(data.get('relations') or [])} RELATIONS"
            + (f" // {len(warnings)} WARNINGS" if warnings else "")
        )
        rows = []
        for item in data.get("chain") or []:
            rows.append([
                str(item.get("object_type", "—")).upper(),
                item.get("object_id", "—"),
                item.get("severity", "INFO"),
                item.get("source", "—"),
                item.get("timestamp", "—"),
            ])
        self._fill(self.lifecycle_table, rows)

    def _context_focus_id(self):
        if self.context.get("focus_id"):
            return str(self.context["focus_id"])
        for object_type in ("packet", "flow", "host", "process", "event", "detection", "alert", "incident", "case", "evidence"):
            value = self.context.get(f"{object_type}_id")
            if value not in (None, ""):
                return f"{object_type}:{value}"
        return None

    def _show_object(self, title, obj, object_type=None, id_key=None):
        self.detail_title.setText(title)
        self.detail.setPlainText(json.dumps(obj, ensure_ascii=False, indent=2, default=str))
        self.open_packet.setEnabled(bool(self._data.get("packets")))
        self._set_object_ref(object_type, obj.get(id_key) if object_type and id_key else None)

    def _set_object_ref(self, object_type, object_id):
        self._selected_object_ref = f"{object_type}:{object_id}" if object_type and object_id else None
        self.show_graph.setEnabled(bool(self._selected_object_ref))
        self.why_detected.setEnabled(object_type in {"event", "detection", "alert", "incident"} and bool(object_id))
        self._load_lifecycle(object_type, object_id)
        if hasattr(self, "path_analysis_tab"):
            self._load_path_analysis(object_type, object_id)

    def open_explanation(self, node_id):
        if not node_id or node_id.split(":", 1)[0] not in {"event", "detection", "alert", "incident"}:
            return
        try:
            from .investigation_explanation import DetectionExplanationDialog
            dialog = DetectionExplanationDialog(self.api_base, node_id, self)
            dialog.graph_requested.connect(lambda focus: self.focus_graph(focus))
            dialog.timeline_requested.connect(self._graph_timeline)
            dialog.navigate_requested.connect(self._graph_navigate)
            dialog.show(); dialog.raise_(); dialog.activateWindow()
            self._explanation_dialog = dialog
        except Exception as exc:
            LOGGER.exception("WHY DETECTED navigation failed object_id=%s", node_id)
            QtWidgets.QMessageBox.warning(self, "WHY DETECTED", str(exc))

    def _show_selected_in_graph(self):
        if self._selected_object_ref:
            self.focus_graph(self._selected_object_ref)

    def focus_graph(self, node_id=None, *, depth=3, search=None):
        self.tabs.setCurrentWidget(self.graph_panel)
        if search:
            self.graph_panel.focus_edit.clear()
            self.graph_panel.set_search_after_load(search)
        else:
            self.graph_panel.set_focus(node_id, depth)

    def _graph_navigate(self, action, object_id, metadata):
        node_type = object_id.split(":", 1)[0]
        if action == "packet_inspector":
            try:
                from .packet_inspector import PacketInspectorDialog
                dialog = PacketInspectorDialog(
                    self.api_base, self.parentWidget(),
                    context={"query": object_id.split(":", 1)[-1]},
                    graph_callback=self.focus_graph,
                )
                dialog.show(); dialog.raise_(); dialog.activateWindow()
                self._packet_dialog = dialog
            except Exception as exc:
                LOGGER.exception("Packet Graph navigation failed object_id=%s", object_id)
                QtWidgets.QMessageBox.warning(self, "Packet Inspector", str(exc))
            return
        if action == "host_explorer":
            parent = self.window()
            dashboard = getattr(parent, "dashboard", None)
            if dashboard and hasattr(dashboard, "open_host_explorer"):
                dashboard.open_host_explorer(focus_host=str(metadata.get("ip") or metadata.get("address") or ""))
            else:
                LOGGER.warning("Host Graph navigation unavailable object_id=%s", object_id)
                QtWidgets.QMessageBox.information(self, "Host Explorer", "Host Explorer is unavailable in this window.")
            return
        if action == "case_manager":
            parent = self.window()
            if hasattr(parent, "open_case"):
                parent.open_case(object_id.split(":", 1)[-1])
                self.close()
            else:
                LOGGER.warning("Case Graph navigation unavailable object_id=%s", object_id)
                QtWidgets.QMessageBox.information(self, "Case Manager", "Case Manager is unavailable in this window.")
            return
        if action in {"process_details", "evidence_graph"}:
            self.focus_graph(object_id)
            return
        index = {"flow": 0, "event": 1, "alert": 2, "incident": 3}.get(node_type)
        key = {"flow": "flow_id", "event": "event_id", "alert": "alert_id", "incident": "incident_id"}.get(node_type)
        if index is not None and key:
            self.context = {key: object_id.split(":", 1)[-1]}
            self.tabs.setCurrentIndex(index)
            self.refresh()
        else:
            LOGGER.warning("Graph navigation unavailable action=%s object_id=%s", action, object_id)
            QtWidgets.QMessageBox.information(self, "Investigation Graph", "No existing destination is available for this object type.")

    def _graph_timeline(self, node_type, object_id, metadata):
        self.context = {f"{node_type}_id": object_id.split(":", 1)[-1]}
        self.tabs.setCurrentWidget(self.timeline_panel)
        self.timeline_panel.set_focus(object_id)

    def _copy(self):
        QtWidgets.QApplication.clipboard().setText(self.detail.toPlainText())

    def _open_packet_inspector(self):
        try:
            from .packet_inspector import PacketInspectorDialog
            flow = self._data.get("flow") or {}
            if not flow and self._selected_object_ref and self._selected_object_ref.startswith("flow:"):
                flow = {"flow_id": self._selected_object_ref.split(":", 1)[1]}
            context = {
                "flow_id": flow.get("flow_id"),
                "protocol": flow.get("protocol"),
            }
            dialog = PacketInspectorDialog(
                self.api_base, self.parentWidget(),
                context={k: v for k, v in context.items() if v},
                graph_callback=self.focus_graph,
            )
            dialog.show()
            dialog.raise_()
            dialog.activateWindow()
            self._packet_dialog = dialog
        except Exception as exc:
            QtWidgets.QMessageBox.warning(self, "Packet Inspector", str(exc))

    def closeEvent(self, event):
        self._timer.stop()
        self.graph_panel.shutdown()
        self.timeline_panel.shutdown()
        if self._context_worker and self._context_worker.isRunning():
            self._context_worker.quit()
            self._context_worker.wait(1500)
        super().closeEvent(event)
