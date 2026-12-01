"""NEXARIS v48.9.2 — live SOC command-center dashboard.

The dashboard is presentation-only. All headline values are derived from the
local analyzer snapshot; there are no fabricated telemetry values or hard-coded
network endpoints.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import math
import time
from pathlib import Path

from PySide6 import QtCore, QtGui, QtWidgets

from .presentation_specs import metric_specs
from .widgets import make_metric
from .charts import build_activity_chart


class LiveTelemetryWidget(QtWidgets.QFrame):
    """Compact real-time operational telemetry panel."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("telemetryPanel")
        grid = QtWidgets.QGridLayout(self)
        grid.setContentsMargins(10, 10, 10, 10)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        self.labels = {}
        specs = [
            ("pps", "ПАКЕТОВ / СЕК", "0", "cyan"),
            ("bps", "THROUGHPUT", "0 B/s", "blue"),
            ("rx", "INGRESS", "0 B/s", "cyan"),
            ("tx", "EGRESS", "0 B/s", "pink"),
            ("events", "EVENTS", "0", "amber"),
            ("proto", "TOP ПРОТОКОЛ", "—", "violet"),
        ]
        for i, (key, title, value, accent) in enumerate(specs):
            box = QtWidgets.QFrame()
            box.setObjectName(f"telemetry_{accent}")
            lay = QtWidgets.QVBoxLayout(box)
            lay.setContentsMargins(8, 7, 8, 7)
            lay.setSpacing(2)
            t = QtWidgets.QLabel(title)
            t.setObjectName("telemetryLabel")
            v = QtWidgets.QLabel(value)
            v.setObjectName("telemetryValue")
            lay.addWidget(t)
            lay.addWidget(v)
            self.labels[key] = v
            grid.addWidget(box, i // 2, i % 2)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)

    def update_values(self, values):
        for key, value in values.items():
            if key in self.labels:
                self.labels[key].setText(str(value))


class NetworkMapWidget(QtWidgets.QFrame):
    """Passive live flow map: local host, remote endpoints and packet volume."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("panelCard")
        self.setMinimumHeight(250)
        self.flows = []
        self.local_ip = None

    def set_flows(self, flows, local_ip=None):
        self.flows = list(flows or [])
        self.local_ip = str(local_ip) if local_ip else None
        self.update()

    def paintEvent(self, event):
        painter = QtGui.QPainter(self)
        try:
            painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
            rect = self.rect().adjusted(10, 30, -10, -10)
            painter.fillRect(rect, QtGui.QColor("#070b18"))

            grid = QtGui.QPen(QtGui.QColor("#172742"), 1)
            painter.setPen(grid)
            for x in range(rect.left(), rect.right(), 32):
                painter.drawLine(x, rect.top(), x, rect.bottom())
            for y in range(rect.top(), rect.bottom(), 24):
                painter.drawLine(rect.left(), y, rect.right(), y)

            if not self.flows:
                painter.setPen(QtGui.QColor("#7183a7"))
                painter.drawText(rect, QtCore.Qt.AlignmentFlag.AlignCenter, "NO ACTIVE FLOWS")
                return

            # Aggregate current flow volume by endpoint so the map reflects the
            # actual connection set instead of drawing arbitrary decorative nodes.
            edge_data = defaultdict(lambda: {"packets": 0, "bytes": 0, "protocols": Counter()})
            endpoints = Counter()
            for flow in self.flows:
                src = str(flow.get("src_ip") or "")
                dst = str(flow.get("dst_ip") or "")
                if not src or not dst:
                    continue
                key = tuple(sorted((src, dst)))
                edge_data[key]["packets"] += int(flow.get("packets", 0) or 0)
                edge_data[key]["bytes"] += int(flow.get("bytes", 0) or 0)
                edge_data[key]["protocols"][str(flow.get("protocol", "ПРОЧЕЕ")).upper()] += 1
                endpoints[src] += int(flow.get("packets", 0) or 0)
                endpoints[dst] += int(flow.get("packets", 0) or 0)

            if not endpoints:
                painter.setPen(QtGui.QColor("#7183a7"))
                painter.drawText(rect, QtCore.Qt.AlignmentFlag.AlignCenter, "NO ADDRESSABLE FLOWS")
                return

            local = self.local_ip
            if not local or local not in endpoints:
                local = endpoints.most_common(1)[0][0]

            center = rect.center()
            painter.setPen(QtGui.QPen(QtGui.QColor("#25466d"), 1))
            for radius in (34, 68, 102):
                painter.drawEllipse(center, radius, max(22, int(radius * 0.55)))

            remote_nodes = [ip for ip, _ in endpoints.most_common(10) if ip != local]
            positions = {local: (float(center.x()), float(center.y()))}
            rx = max(55.0, rect.width() * 0.32)
            ry = max(35.0, rect.height() * 0.30)
            for index, ip in enumerate(remote_nodes):
                angle = math.tau * index / max(1, len(remote_nodes)) - math.pi / 2
                positions[ip] = (center.x() + rx * math.cos(angle), center.y() + ry * math.sin(angle))

            max_packets = max((v["packets"] for v in edge_data.values()), default=1)
            for (a_ip, b_ip), info in edge_data.items():
                a = positions.get(a_ip)
                b = positions.get(b_ip)
                if not a or not b:
                    continue
                strength = 1 + min(3, int((info["packets"] / max_packets) * 3))
                color = "#35d9ff" if "TCP" in info["protocols"] else "#4a7dff"
                painter.setPen(QtGui.QPen(QtGui.QColor(color), strength))
                painter.drawLine(int(a[0]), int(a[1]), int(b[0]), int(b[1]))

            for ip, (x, y) in positions.items():
                is_local = ip == local
                color = QtGui.QColor("#ff20d9" if is_local else "#35d9ff")
                radius = 5 if is_local else 3.5
                painter.setPen(QtGui.QPen(color, 1))
                painter.setBrush(color)
                painter.drawEllipse(QtCore.QPointF(x, y), radius, radius)
                painter.setPen(QtGui.QColor("#d5def1" if is_local else "#8190ad"))
                label = f"{ip}  ({endpoints[ip]:,})"
                painter.drawText(int(x + 8), int(y + 4), label)
        finally:
            painter.end()


class DashboardView:
    def __init__(self, QtCoreIgnored, QtGuiIgnored, QtWidgetsIgnored, root_dir: Path):
        self.root_dir = root_dir
        self.metric_specs = metric_specs()
        self.last_packets = 0
        self._last_activity = 0.0
        self._prev_counters = None
        self._prev_sample_time = None
        self._packet_inspector = None
        self._traffic_dialog = None
        self._host_dialog = None
        self._latest_dashboard = {}
        self._latest_flows = []
        self._latest_events = []
        self._build()

    def _build(self):
        W = QtWidgets
        Q = QtCore
        self.page = W.QWidget()
        outer = W.QVBoxLayout(self.page)
        outer.setContentsMargins(20, 16, 20, 14)
        outer.setSpacing(10)

        head = W.QHBoxLayout()
        title = W.QVBoxLayout()
        h = W.QLabel("ОБЗОР")
        h.setObjectName("pageTitle")
        title.addWidget(h)
        subtitle = W.QLabel("Real-time threat visibility // live analyzer telemetry // cyber SOC")
        subtitle.setObjectName("pageSubtitle")
        title.addWidget(subtitle)
        head.addLayout(title)
        head.addStretch()
        self.capture_state = W.QLabel("○ IDLE")
        self.capture_state.setObjectName("topStatus")
        head.addWidget(self.capture_state)
        outer.addLayout(head)

        metrics = W.QGridLayout()
        metrics.setSpacing(10)
        self.cards = []
        for i, spec in enumerate(self.metric_specs):
            card = make_metric(W, spec)
            actions = {
                "packets": (self.open_packet_inspector, "Открыть обозреватель пакетов"),
                "traffic": (self.open_traffic_analysis, "Открыть анализ трафика"),
                "flows": (lambda: self.open_investigation("flows"), "Открыть расследование потока"),
                "hosts": (self.open_host_explorer, "Открыть обозреватель узлов"),
                "events": (lambda: self.open_investigation("events"), "Открыть расследование события"),
                "alerts": (lambda: self.open_investigation("alerts"), "Открыть расследование оповещения"),
                "incidents": (lambda: self.open_investigation("incidents"), "Открыть расследование инцидента"),
            }
            if spec.key in actions:
                handler, tip = actions[spec.key]
                card.clicked.connect(handler)
                card.setToolTip(tip)
            self.cards.append(card)
            metrics.addWidget(card, 0, i)
        outer.addLayout(metrics)
        graph_row = W.QHBoxLayout()
        graph_row.addStretch()
        graph_button = W.QPushButton("ОТКРЫТЬ ГРАФ РАССЛЕДОВАНИЯ")
        graph_button.setObjectName("secondary")
        graph_button.clicked.connect(lambda: self.open_investigation("graph"))
        graph_row.addWidget(graph_button)
        outer.addLayout(graph_row)

        mid = W.QHBoxLayout()
        mid.setSpacing(10)

        activity_panel = W.QFrame()
        activity_panel.setObjectName("panelCard")
        activity_layout = W.QVBoxLayout(activity_panel)
        activity_layout.setContentsMargins(10, 8, 10, 10)
        header = W.QHBoxLayout()
        label = W.QLabel("◈  СЕТЕВАЯ АКТИВНОСТЬ")
        label.setObjectName("panelTitle")
        header.addWidget(label)
        header.addStretch()
        self.activity_label = W.QLabel("0.0 packets / sec")
        self.activity_label.setObjectName("panelHint")
        header.addWidget(self.activity_label)
        live = W.QPushButton("LIVE  ⟶")
        live.setObjectName("primary")
        live.setMaximumWidth(85)
        header.addWidget(live)
        activity_layout.addLayout(header)
        self.chart = build_activity_chart(QtCore, QtGui, QtWidgets)
        activity_layout.addWidget(self.chart, 1)
        mid.addWidget(activity_panel, 2)

        snapshot_panel = W.QFrame()
        snapshot_panel.setObjectName("riskPanel")
        snapshot_layout = W.QVBoxLayout(snapshot_panel)
        snapshot_layout.setContentsMargins(10, 8, 10, 10)
        snapshot_header = W.QHBoxLayout()
        snapshot_title = W.QLabel("◈  СОСТОЯНИЕ БЕЗОПАСНОСТИ")
        snapshot_title.setObjectName("panelTitle")
        snapshot_header.addWidget(snapshot_title)
        snapshot_header.addStretch()
        self.risk_label = W.QLabel("—")
        self.risk_label.setObjectName("riskText")
        snapshot_header.addWidget(self.risk_label)
        snapshot_layout.addLayout(snapshot_header)

        self.telemetry = LiveTelemetryWidget()
        snapshot_layout.addWidget(self.telemetry, 1)

        self.risk_note = W.QLabel('No synthetic risk score is calculated from severity labels.')
        self.risk_note.setObjectName('panelHint')
        self.risk_note.setWordWrap(True)
        snapshot_layout.addWidget(self.risk_note)

        self.snapshot = W.QLabel("WAITING FOR LIVE TELEMETRY…")
        self.snapshot.setObjectName("panelHint")
        self.snapshot.setWordWrap(True)
        snapshot_layout.addWidget(self.snapshot)

        self.capture_callback = None
        self.start_capture_button = W.QPushButton("▶  START LIVE CAPTURE")
        self.start_capture_button.setObjectName("primary")
        self.start_capture_button.clicked.connect(self._emit_capture)
        snapshot_layout.addWidget(self.start_capture_button)
        mid.addWidget(snapshot_panel, 1)
        outer.addLayout(mid, 3)

        bottom = W.QHBoxLayout()
        bottom.setSpacing(10)
        self.conn_table = self._table(["ИСТОЧНИК", "НАЗНАЧЕНИЕ", "ПРОТОКОЛ", "ПАКЕТЫ"])
        self.conn_table.itemDoubleClicked.connect(lambda _item: self._open_selected_flow())
        bottom.addWidget(self._panel_with("⌁  ТОП СОЕДИНЕНИЙ", self.conn_table), 1)
        self.map = NetworkMapWidget()
        bottom.addWidget(self._panel_with("⌘  ЖИВАЯ СЕТЕВАЯ КАРТА", self.map), 1)
        self.event_list = W.QListWidget()
        self.event_list.setObjectName("eventList")
        self.event_list.itemDoubleClicked.connect(lambda _item: self._open_selected_event())
        bottom.addWidget(self._panel_with("✦  RECENT СОБЫТИЯ БЕЗОПАСНОСТИ", self.event_list), 1)
        outer.addLayout(bottom, 2)

        footer = W.QLabel("// SECURITY IS A PROCESS, NOT A PRODUCT //")
        footer.setObjectName("panelHint")
        footer.setAlignment(Q.Qt.AlignmentFlag.AlignCenter)
        outer.addWidget(footer)

        self.timer = Q.QTimer(self.page)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self._tick)
        self.timer.start()

    def _panel_with(self, title, widget):
        frame = QtWidgets.QFrame()
        frame.setObjectName("panelCard")
        layout = QtWidgets.QVBoxLayout(frame)
        layout.setContentsMargins(12, 10, 12, 11)
        label = QtWidgets.QLabel(title)
        label.setObjectName("panelTitle")
        layout.addWidget(label)
        layout.addWidget(widget, 1)
        return frame

    def _table(self, headers):
        table = QtWidgets.QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.verticalHeader().setVisible(False)
        table.setAlternatingRowColors(True)
        table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        table.horizontalHeader().setStretchLastSection(True)
        return table

    def _open_selected_flow(self):
        row = self.conn_table.currentRow()
        if row < 0:
            return
        item = self.conn_table.item(row, 0)
        flow = item.data(QtCore.Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(flow, dict):
            return
        flow_id = flow.get("flow_id")
        context = {"flow_id": flow_id} if flow_id else {
            "search": f"{flow.get('src_ip','')} {flow.get('dst_ip','')} {flow.get('src_port','')} {flow.get('dst_port','')}"
        }
        self.open_investigation("flows", context)

    def _open_selected_event(self):
        item = self.event_list.currentItem()
        event = item.data(QtCore.Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(event, dict):
            return
        event_id = event.get("event_id")
        context = {"event_id": event_id} if event_id else None
        self.open_investigation("events", context)

    def open_investigation(self, focus="flows", context=None):
        try:
            from .investigation_workspace import InvestigationWorkspaceDialog
            try:
                import config_manager
                cfg = config_manager.load_config()
                api = cfg.get("api", {}) if isinstance(cfg, dict) else {}
                base = f"http://{api.get('host', '127.0.0.1')}:{int(api.get('port', 8765))}"
            except Exception:
                base = "http://127.0.0.1:8765"
            dialog = InvestigationWorkspaceDialog(base, self.page, focus=focus, context=context)
            dialog.setAttribute(QtCore.Qt.WidgetAttribute.WA_DeleteOnClose, True)
            dialog.show()
            dialog.raise_()
            dialog.activateWindow()
            setattr(self, "_investigation_workspace", dialog)
        except Exception as exc:
            QtWidgets.QMessageBox.warning(self.page, "Investigation Workspace", str(exc))

    def _telemetry_api_snapshot(self):
        snapshot = dict(self._latest_dashboard or {})
        snapshot.setdefault("packets", self.last_packets)
        snapshot.setdefault("bytes", 0)
        return snapshot

    def open_traffic_analysis(self):
        try:
            from .telemetry_dialogs import TrafficAnalysisDialog
            if self._traffic_dialog is None:
                self._traffic_dialog = TrafficAnalysisDialog(self._telemetry_api_snapshot(), self._latest_flows, self.page)
                self._traffic_dialog.setAttribute(QtCore.Qt.WidgetAttribute.WA_DeleteOnClose, True)
                self._traffic_dialog.destroyed.connect(lambda: setattr(self, "_traffic_dialog", None))
            else:
                self._traffic_dialog.refresh(self._telemetry_api_snapshot(), self._latest_flows)
            self._traffic_dialog.show(); self._traffic_dialog.raise_(); self._traffic_dialog.activateWindow()
        except Exception as exc:
            QtWidgets.QMessageBox.warning(self.page, "Traffic Analysis", str(exc))

    def open_host_explorer(self, focus_host=None):
        try:
            from .telemetry_dialogs import HostExplorerDialog
            if self._host_dialog is None:
                self._host_dialog = HostExplorerDialog(
                    self._telemetry_api_snapshot(), self._latest_flows, self.page,
                    focus_host=focus_host,
                    graph_callback=lambda _node_id, search: self.open_investigation(
                        "graph", {"search": search}
                    ),
                )
                self._host_dialog.setAttribute(QtCore.Qt.WidgetAttribute.WA_DeleteOnClose, True)
                self._host_dialog.destroyed.connect(lambda: setattr(self, "_host_dialog", None))
            else:
                self._host_dialog.refresh(self._telemetry_api_snapshot(), self._latest_flows)
                if focus_host:
                    self._host_dialog.set_focus_host(focus_host)
            self._host_dialog.show(); self._host_dialog.raise_(); self._host_dialog.activateWindow()
        except Exception as exc:
            QtWidgets.QMessageBox.warning(self.page, "Host Explorer", str(exc))

    def open_packet_inspector(self):
        try:
            from .packet_inspector import PacketInspectorDialog
            try:
                import config_manager
                cfg = config_manager.load_config()
                api = cfg.get("api", {}) if isinstance(cfg, dict) else {}
                base = f"http://{api.get('host', '127.0.0.1')}:{int(api.get('port', 8765))}"
            except Exception:
                base = "http://127.0.0.1:8765"
            if self._packet_inspector is None:
                self._packet_inspector = PacketInspectorDialog(
                    base, self.page,
                    graph_callback=lambda node_id: self.open_investigation(
                        "graph", {"focus_id": node_id}
                    ),
                )
                self._packet_inspector.setAttribute(QtCore.Qt.WidgetAttribute.WA_DeleteOnClose, True)
                self._packet_inspector.destroyed.connect(lambda: setattr(self, "_packet_inspector", None))
            self._packet_inspector.show()
            self._packet_inspector.raise_()
            self._packet_inspector.activateWindow()
        except Exception as exc:
            QtWidgets.QMessageBox.warning(self.page, "Packet Inspector", str(exc))

    def set_capture_state(self, running, starting=False, stopping=False):
        """Reflect the real capture lifecycle in the dashboard controls."""
        if not hasattr(self, "start_capture_button"):
            return
        if starting:
            self.start_capture_button.setText("◌  STARTING CAPTURE…")
            self.start_capture_button.setEnabled(False)
            self.capture_state.setText("● STARTING")
            return
        if stopping:
            self.start_capture_button.setText("◌  STOPPING CAPTURE…")
            self.start_capture_button.setEnabled(False)
            self.capture_state.setText("● STOPPING")
            return
        if running:
            self.start_capture_button.setText("■  STOP LIVE CAPTURE")
            self.start_capture_button.setEnabled(True)
            self.capture_state.setText("● CAPTURING")
        else:
            self.start_capture_button.setText("▶  START LIVE CAPTURE")
            self.start_capture_button.setEnabled(True)
            self.capture_state.setText("○ STOPPED")

    def set_backend_state(self, online, error=None):
        """Show API reachability without claiming that capture is active."""
        if online:
            return
        self.capture_state.setText("● API OFFLINE")
        self.snapshot.setText(f"API ТЕЛЕМЕТРИИ НЕДОСТУПЕН\n{error or 'No response from local API'}")

    def _emit_capture(self):
        if self.capture_callback:
            self.capture_callback()

    def _tick(self):
        self.chart.push(self._last_activity)

    def update_telemetry(self, dashboard, flows, events, detection):
        data = dashboard or {}
        flows = list(flows or [])
        events = list(events or [])
        self._latest_flows = flows
        self._latest_events = events

        packets = int(data.get("packets", data.get("packet_count", 0)) or 0)
        traffic = int(data.get("bytes", data.get("total_bytes", 0)) or 0)
        tracked_flows = int(data.get("flows", len(flows)) or len(flows))
        active_flows = int(data.get("active_flows", 0) or 0)
        hosts = int(data.get("hosts", 0) or 0)
        if not hosts:
            hosts = len({x.get("src_ip") for x in flows if x.get("src_ip")} | {x.get("dst_ip") for x in flows if x.get("dst_ip")})
        event_total = int(data.get("security_events_total", 0) or 0)
        if not event_total:
            event_total = len(events)
        alerts = int(data.get("alerts", 0) or 0)
        new_alerts = int(data.get("new_alerts", 0) or 0)
        incidents = int(data.get("incidents", 0) or 0)
        open_incidents = int(data.get("open_incidents", 0) or 0)

        now = time.monotonic()
        rx = int(data.get("rx_bytes", 0) or 0)
        tx = int(data.get("tx_bytes", 0) or 0)
        if self._prev_counters is None:
            self._prev_counters = (packets, traffic, rx, tx)
            self._prev_sample_time = now
            pps = bps = rxps = txps = 0.0
        else:
            elapsed = max(0.25, now - (self._prev_sample_time or now))
            prev_packets, prev_traffic, prev_rx, prev_tx = self._prev_counters
            pps = max(0, packets - prev_packets) / elapsed
            bps = max(0, traffic - prev_traffic) / elapsed
            rxps = max(0, rx - prev_rx) / elapsed
            txps = max(0, tx - prev_tx) / elapsed
            self._prev_counters = (packets, traffic, rx, tx)
            self._prev_sample_time = now

        self._last_activity = pps
        self.activity_label.setText(f"{pps:,.1f} packets / sec   •   {self._fmt_rate(bps)}")
        self.last_packets = packets

        # Every card gets a metric-specific live series. No shared/random sparkline.
        severity_counts = {str(k).upper(): int(v) for k, v in (data.get("security_events") or {}).items()}
        med_plus = severity_counts.get("MEDIUM", 0) + severity_counts.get("HIGH", 0) + severity_counts.get("CRITICAL", 0)
        series = {
            "packets": pps,
            "traffic": bps,
            "flows": active_flows,
            "hosts": hosts,
            "events": max(0, event_total - getattr(self, "_last_event_total", event_total)),
            "alerts": new_alerts,
            "incidents": open_incidents,
        }
        self._last_event_total = event_total
        self._latest_dashboard = dict(data)
        self._latest_dashboard.update({"packets_per_second": pps, "bytes_per_second": bps, "rx_bytes_per_second": rxps, "tx_bytes_per_second": txps})
        if self._traffic_dialog is not None:
            self._traffic_dialog.refresh(self._latest_dashboard, self._latest_flows)
        if self._host_dialog is not None:
            self._host_dialog.refresh(self._latest_dashboard, self._latest_flows)

        secondary = {
            "packets": f"{pps:,.1f} pkt/s   // LIVE",
            "traffic": f"{self._fmt_rate(bps)}   // LIVE",
            "flows": f"{active_flows:,} ACTIVE / {tracked_flows:,} TRACKED",
            "hosts": f"{hosts:,} ACTIVE ENDPOINTS",
            "events": self._severity_line(severity_counts),
            "alerts": f"{new_alerts:,} NEW / {alerts:,} TOTAL",
            "incidents": f"{open_incidents:,} OPEN / {incidents:,} TOTAL",
        }
        values = {
            "packets": f"{packets:,}",
            "traffic": self._fmt(traffic),
            "flows": f"{active_flows:,}",
            "hosts": f"{hosts:,}",
            "events": f"{event_total:,}",
            "alerts": f"{alerts:,}",
            "incidents": f"{incidents:,}",
        }
        for card in self.cards:
            card.value_label.setText(values.get(card.key, "—"))
            card.delta_label.setText(secondary.get(card.key, "—"))
            card.spark.push(series.get(card.key, 0))

        protocols = data.get("protocols") or {}
        top_proto = max(protocols, key=protocols.get) if protocols else "—"
        self.telemetry.update_values({
            "pps": f"{pps:,.1f}",
            "bps": self._fmt_rate(bps),
            "rx": self._fmt_rate(rxps),
            "tx": self._fmt_rate(txps),
            "events": f"{event_total:,}",
            "proto": str(top_proto).upper(),
        })

        risk = self._risk(events, data)
        self.risk_label.setText(risk if risk else 'UNKNOWN')
        self.risk_note.setText(
            'Observed risk label from the existing security telemetry.'
            if risk else 'Risk status is UNKNOWN because no observed security label is available.'
        )

        severity_text = self._severity_line(severity_counts)
        top = "—"
        if flows:
            flow = max(flows, key=lambda item: int(item.get("packets", 0) or 0))
            top = (
                f"{flow.get('src_ip', '—')}:{flow.get('src_port', '—')} → "
                f"{flow.get('dst_ip', '—')}:{flow.get('dst_port', '—')}"
            )
        interface = data.get("capture_interface") or "interface not selected"
        mode = str(data.get("capture_mode") or "IDLE").upper()
        status = str(data.get("capture_status") or "IDLE").upper()
        self.snapshot.setText(
            f"EVENTS  {severity_text}"
            f"\nTOP CONNECTION  {top}"
            f"\nИСТОЧНИК  {mode}  •  STATUS  {status}  •  {interface}"
            f"\nDETECTION 2.0  •  {'ONLINE' if detection is not None else 'WAITING'}"
        )
        status_label = {
            "CAPTURING": "● CAPTURING",
            "STARTING": "● STARTING",
            "STOPPING": "● STOPPING",
            "REPLAYING": "● PCAP REPLAY",
            "ERROR": "● CAPTURE ERROR",
            "IDLE": "○ IDLE",
        }.get(status, f"○ {status}")
        self.capture_state.setText(status_label)

        ranked_flows = sorted(flows, key=lambda item: int(item.get("packets", 0) or 0), reverse=True)
        self.conn_table.setUpdatesEnabled(False)
        try:
            self.conn_table.setRowCount(min(8, len(ranked_flows)))
            for row, flow in enumerate(ranked_flows[:8]):
                values = [
                    flow.get("src_ip", "—"),
                    f"{flow.get('dst_ip', '—')}:{flow.get('dst_port', '—')}",
                    flow.get("protocol", "—"),
                    f"{int(flow.get('packets', 0) or 0):,}",
                ]
                for column, value in enumerate(values):
                    cell = QtWidgets.QTableWidgetItem(str(value))
                    if column == 0:
                        cell.setData(QtCore.Qt.ItemDataRole.UserRole, flow)
                    self.conn_table.setItem(row, column, cell)
        finally:
            self.conn_table.setUpdatesEnabled(True)

        self.map.set_flows(ranked_flows[:30], data.get("local_ip"))
        self.event_list.setUpdatesEnabled(False)
        try:
            self.event_list.clear()
            for event in events[:8]:
                severity = str(event.get("severity", "INFO")).upper()
                timestamp = str(event.get("timestamp") or event.get("created_at") or "—")
                event_type = event.get("event_type") or event.get("description") or "Security event"
                source = event.get("source_ip") or ""
                destination = event.get("destination_ip") or ""
                suffix = f"  {source} → {destination}" if source or destination else ""
                item = QtWidgets.QListWidgetItem(f"{timestamp}  [{severity}]  {event_type}{suffix}")
                item.setData(QtCore.Qt.ItemDataRole.UserRole, event)
                self.event_list.addItem(item)
        finally:
            self.event_list.setUpdatesEnabled(True)

    @staticmethod
    def _severity_line(counts):
        parts = []
        for key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            if counts.get(key, 0):
                parts.append(f"{key[:3]} {counts[key]:,}")
        return "  ·  ".join(parts) if parts else "NO SIGNALS"

    @staticmethod
    def _risk(events, data):
        order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        values = [str(event.get("severity", "INFO")).upper() for event in events[:100]]
        event_risk = max(values, key=lambda value: order.get(value, 0)) if values else "INFO"
        severity_counts = {str(k).upper(): int(v) for k, v in (data.get("security_events") or {}).items()}
        if severity_counts.get("CRITICAL", 0):
            return "CRITICAL"
        if severity_counts.get("HIGH", 0):
            return "HIGH"
        if severity_counts.get("MEDIUM", 0):
            return "MEDIUM"
        return event_risk

    @staticmethod
    def _fmt_rate(value):
        try:
            value = float(value)
        except (TypeError, ValueError):
            return "—"
        units = ["B/s", "KB/s", "MB/s", "GB/s"]
        index = 0
        while value >= 1024 and index < len(units) - 1:
            value /= 1024
            index += 1
        return f"{value:.1f} {units[index]}"

    @staticmethod
    def _fmt(value):
        try:
            value = float(value)
        except (TypeError, ValueError):
            return str(value)
        units = ["B", "KB", "MB", "GB", "TB"]
        index = 0
        while value >= 1024 and index < len(units) - 1:
            value /= 1024
            index += 1
        if index == 0:
            return f"{value:.0f} B"
        return f"{value:.1f} {units[index]}"
