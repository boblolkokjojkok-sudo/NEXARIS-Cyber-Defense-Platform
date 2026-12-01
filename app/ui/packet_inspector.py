"""NEXARIS Packet Inspector 1.0 — bounded, read-only live packet investigation."""
from __future__ import annotations

import json
import urllib.parse
import urllib.request

from PySide6 import QtCore, QtGui, QtWidgets


class PacketInspectorDialog(QtWidgets.QDialog):
    def __init__(self, api_base: str, parent=None, *, context=None, graph_callback=None):
        super().__init__(parent)
        self.api_base = api_base.rstrip("/")
        self.context = dict(context or {})
        self.graph_callback = graph_callback
        self.setWindowTitle("NEXARIS // PACKET INSPECTOR 1.0")
        self.resize(1180, 720)
        self.setMinimumSize(900, 600)
        self._rows = []
        self._selected = None
        self._build()
        self._timer = QtCore.QTimer(self)
        self._timer.setInterval(1200)
        self._timer.timeout.connect(self.refresh)
        self._timer.start()
        self.refresh()

    def _build(self):
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(8)

        head = QtWidgets.QHBoxLayout()
        title = QtWidgets.QLabel("PACKET INSPECTOR")
        title.setObjectName("pageTitle")
        head.addWidget(title)
        sub = QtWidgets.QLabel("bounded live evidence buffer // read-only investigation")
        sub.setObjectName("panelHint")
        head.addWidget(sub)
        head.addStretch()
        self.status = QtWidgets.QLabel("● CONNECTING")
        self.status.setObjectName("topStatus")
        head.addWidget(self.status)
        root.addLayout(head)

        filters = QtWidgets.QHBoxLayout()
        self.query = QtWidgets.QLineEdit()
        self.query.setPlaceholderText("SEARCH IP / PORT / PROTOCOL / SUMMARY...")
        self.query.returnPressed.connect(self.refresh)
        filters.addWidget(self.query, 3)
        self.protocol = QtWidgets.QComboBox()
        self.protocol.addItems(["ALL", "TCP", "UDP", "ICMP", "ARP", "IP", "IPv6", "OTHER"])
        filters.addWidget(self.protocol)
        self.direction = QtWidgets.QComboBox()
        self.direction.addItems(["ALL", "TX", "RX", "OTHER"])
        filters.addWidget(self.direction)
        refresh = QtWidgets.QPushButton("REFRESH")
        refresh.clicked.connect(self.refresh)
        filters.addWidget(refresh)
        clear = QtWidgets.QPushButton("CLEAR")
        clear.clicked.connect(self._clear)
        filters.addWidget(clear)
        root.addLayout(filters)

        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Vertical)
        top = QtWidgets.QFrame(); top.setObjectName("panelCard")
        tl = QtWidgets.QVBoxLayout(top); tl.setContentsMargins(8, 8, 8, 8)
        self.table = QtWidgets.QTableWidget(0, 9)
        self.table.setHorizontalHeaderLabels(["ID", "TIME", "DIR", "PROTO", "SOURCE", "SPORT", "DESTINATION", "DPORT", "BYTES"])
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setStretchLastSection(False)
        self.table.horizontalHeader().setSectionResizeMode(4, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(6, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        tl.addWidget(self.table, 1)
        split.addWidget(top)

        detail = QtWidgets.QFrame(); detail.setObjectName("panelCard")
        dl = QtWidgets.QVBoxLayout(detail); dl.setContentsMargins(8, 8, 8, 8)
        dh = QtWidgets.QHBoxLayout()
        self.detail_title = QtWidgets.QLabel("PACKET DETAILS // select a packet")
        self.detail_title.setObjectName("panelTitle")
        dh.addWidget(self.detail_title); dh.addStretch()
        self.copy_btn = QtWidgets.QPushButton("COPY SUMMARY")
        self.copy_btn.clicked.connect(self._copy_summary)
        dh.addWidget(self.copy_btn)
        self.graph_btn = QtWidgets.QPushButton("SHOW IN GRAPH")
        self.graph_btn.clicked.connect(self._show_in_graph)
        self.graph_btn.setEnabled(False)
        dh.addWidget(self.graph_btn)
        dl.addLayout(dh)

        tabs = QtWidgets.QTabWidget()
        self.details = QtWidgets.QPlainTextEdit(); self.details.setReadOnly(True)
        self.layers = QtWidgets.QPlainTextEdit(); self.layers.setReadOnly(True)
        self.hex_view = QtWidgets.QPlainTextEdit(); self.hex_view.setReadOnly(True)
        tabs.addTab(self.details, "DETAILS")
        tabs.addTab(self.layers, "LAYERS")
        tabs.addTab(self.hex_view, "HEX / RAW")
        dl.addWidget(tabs, 1)
        split.addWidget(detail)
        split.setSizes([390, 260])
        root.addWidget(split, 1)

        self.footer = QtWidgets.QLabel("Payload bytes are not retained unless privacy.store_payload is enabled. Buffer is bounded to protect analyzer performance.")
        self.footer.setObjectName("panelHint")
        root.addWidget(self.footer)

    def _clear(self):
        self.query.clear()
        self.protocol.setCurrentIndex(0)
        self.direction.setCurrentIndex(0)
        self.refresh()

    def _url(self, path, params=None):
        url = self.api_base + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v not in (None, "", "ALL")})
        return url

    def _get_json(self, path, params=None):
        with urllib.request.urlopen(self._url(path, params), timeout=1.2) as response:
            return json.loads(response.read().decode("utf-8"))

    def refresh(self):
        try:
            params = {
                "limit": 300,
                "query": self.query.text().strip(),
                "protocol": self.protocol.currentText(),
                "direction": self.direction.currentText(),
                **self.context,
            }
            rows = self._get_json("/api/v1/packets", params)
            if not isinstance(rows, list):
                raise RuntimeError(rows.get("error", "packet API error"))
            self._rows = rows
            self._populate(rows)
            meta = self._get_json("/api/v1/packet-store") if False else None
            self.status.setText(f"● LIVE  // {len(rows)} BUFFERED")
        except Exception as exc:
            self.status.setText("● API OFFLINE")
            self.footer.setText(f"Packet API unavailable: {exc}")

    def _populate(self, rows):
        selected_id = self._selected.get("packet_id") if self._selected else None
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            values = [
                row.get("packet_id", "—"), row.get("timestamp", "—"), row.get("direction", "—"),
                row.get("protocol", "—"), row.get("src_ip", "—"), row.get("src_port", "—"),
                row.get("dst_ip", "—"), row.get("dst_port", "—"), f"{int(row.get('size', 0) or 0):,}",
            ]
            for c, value in enumerate(values):
                self.table.setItem(r, c, QtWidgets.QTableWidgetItem(str(value)))
            if selected_id is not None and row.get("packet_id") == selected_id:
                self.table.selectRow(r)
        self.table.setUpdatesEnabled(True)
        if not rows:
            self._selected = None
            self._show(None)

    def _selection_changed(self):
        items = self.table.selectedItems()
        if not items:
            return
        row = items[0].row()
        if 0 <= row < len(self._rows):
            self._selected = self._rows[row]
            self._show(self._selected)

    def _show(self, packet):
        if not packet:
            self.detail_title.setText("PACKET DETAILS // select a packet")
            self.details.clear(); self.layers.clear(); self.hex_view.clear()
            self.graph_btn.setEnabled(False)
            return
        self.detail_title.setText(f"PACKET #{packet.get('packet_id')} // {packet.get('protocol', 'OTHER')}")
        self.graph_btn.setEnabled(packet.get("packet_id") is not None)
        headers = packet.get("headers", {})
        detail = {
            "packet_id": packet.get("packet_id"),
            "timestamp": packet.get("timestamp"),
            "direction": packet.get("direction"),
            "protocol": packet.get("protocol"),
            "size": packet.get("size"),
            "source": f"{packet.get('src_ip') or '—'}:{packet.get('src_port') or '—'}",
            "destination": f"{packet.get('dst_ip') or '—'}:{packet.get('dst_port') or '—'}",
            "flow_key": packet.get("flow_key"),
            "summary": packet.get("summary"),
            "headers": headers,
        }
        self.details.setPlainText(json.dumps(detail, ensure_ascii=False, indent=2, default=str))
        layer_lines = [f"{i+1:02d}. {name}" for i, name in enumerate(packet.get("layers", []))]
        if headers.get("ethernet"):
            layer_lines.append("\n[ Ethernet ]\n" + json.dumps(headers["ethernet"], indent=2, ensure_ascii=False))
        for name in ("arp", "ip", "tcp", "udp", "icmp"):
            if headers.get(name):
                layer_lines.append(f"\n[ {name.upper()} ]\n" + json.dumps(headers[name], indent=2, ensure_ascii=False))
        self.layers.setPlainText("\n".join(layer_lines) or "No parsed layers")
        if packet.get("raw_hex"):
            hx = packet["raw_hex"]
            lines = [hx[i:i+32] for i in range(0, len(hx), 32)]
            self.hex_view.setPlainText("\n".join(lines))
        else:
            self.hex_view.setPlainText("RAW BYTES NOT STORED\n\nEnable privacy.store_payload to retain a bounded raw-byte view.\nParsed packet headers remain available for investigation.")

    def _copy_summary(self):
        if not self._selected:
            return
        p = self._selected
        text = (f"NEXARIS PACKET #{p.get('packet_id')} | {p.get('timestamp')} | {p.get('protocol')} | "
                f"{p.get('src_ip')}:{p.get('src_port')} -> {p.get('dst_ip')}:{p.get('dst_port')} | "
                f"{p.get('size')} bytes | {p.get('direction')}")
        QtWidgets.QApplication.clipboard().setText(text)

    def _show_in_graph(self):
        if not self._selected or self._selected.get("packet_id") is None:
            return
        node_id = f"packet:{self._selected['packet_id']}"
        if self.graph_callback:
            self.graph_callback(node_id)
            return
        try:
            from .investigation_workspace import InvestigationWorkspaceDialog
            dialog = InvestigationWorkspaceDialog(
                self.api_base, self.parentWidget(), focus="graph", context={"focus_id": node_id}
            )
            dialog.show(); dialog.raise_(); dialog.activateWindow()
            self._graph_workspace = dialog
        except Exception as exc:
            QtWidgets.QMessageBox.warning(self, "Investigation Graph", str(exc))
