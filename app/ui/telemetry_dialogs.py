"""NEXARIS live telemetry drill-down dialogs.

Presentation-only views over the latest dashboard snapshot. No mock values are
introduced; tables are derived from the flows and dashboard counters supplied
by the live analyzer.
"""
from __future__ import annotations

from collections import Counter, defaultdict

from PySide6 import QtCore, QtWidgets


class TrafficAnalysisDialog(QtWidgets.QDialog):
    def __init__(self, dashboard=None, flows=None, parent=None):
        super().__init__(parent)
        self.setWindowTitle("NEXARIS // Traffic Analysis")
        self.resize(1050, 650)
        self.dashboard = dashboard or {}
        self.flows = list(flows or [])
        self._build()
        self.refresh(self.dashboard, self.flows)

    def _build(self):
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 14)
        root.setSpacing(10)

        title = QtWidgets.QLabel("TRAFFIC ANALYSIS")
        title.setObjectName("pageTitle")
        root.addWidget(title)
        hint = QtWidgets.QLabel("Live traffic derived from the current NEXARIS capture snapshot")
        hint.setObjectName("panelHint")
        root.addWidget(hint)

        metrics = QtWidgets.QHBoxLayout()
        self.metric_labels = {}
        for key, label in (("bytes", "TOTAL TRAFFIC"), ("pps", "PACKETS / SEC"), ("bps", "THROUGHPUT"), ("rx", "INGRESS"), ("tx", "EGRESS")):
            box = QtWidgets.QFrame(); box.setObjectName("panelCard")
            lay = QtWidgets.QVBoxLayout(box); lay.setContentsMargins(10, 8, 10, 8)
            t = QtWidgets.QLabel(label); t.setObjectName("cardLabel")
            v = QtWidgets.QLabel("—"); v.setObjectName("metricValue")
            lay.addWidget(t); lay.addWidget(v)
            self.metric_labels[key] = v
            metrics.addWidget(box)
        root.addLayout(metrics)

        splitter = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)
        left = QtWidgets.QFrame(); left.setObjectName("panelCard")
        ll = QtWidgets.QVBoxLayout(left)
        lt = QtWidgets.QLabel("PROTOCOL DISTRIBUTION"); lt.setObjectName("panelTitle"); ll.addWidget(lt)
        self.proto_table = QtWidgets.QTableWidget(0, 3)
        self.proto_table.setHorizontalHeaderLabels(["PROTOCOL", "PACKETS", "%"])
        self.proto_table.horizontalHeader().setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Stretch)
        ll.addWidget(self.proto_table, 1)
        splitter.addWidget(left)

        right = QtWidgets.QFrame(); right.setObjectName("panelCard")
        rl = QtWidgets.QVBoxLayout(right)
        rt = QtWidgets.QLabel("TOP CONNECTIONS"); rt.setObjectName("panelTitle"); rl.addWidget(rt)
        self.flow_table = QtWidgets.QTableWidget(0, 6)
        self.flow_table.setHorizontalHeaderLabels(["SOURCE", "DESTINATION", "PROTO", "PACKETS", "BYTES", "DURATION"])
        self.flow_table.horizontalHeader().setSectionResizeMode(1, QtWidgets.QHeaderView.ResizeMode.Stretch)
        rl.addWidget(self.flow_table, 1)
        splitter.addWidget(right)
        splitter.setSizes([330, 680])
        root.addWidget(splitter, 1)

        close = QtWidgets.QPushButton("CLOSE")
        close.clicked.connect(self.close)
        root.addWidget(close, 0, QtCore.Qt.AlignmentFlag.AlignRight)

    @staticmethod
    def _fmt_bytes(value):
        n = float(value or 0)
        units = ("B", "KB", "MB", "GB", "TB")
        for unit in units:
            if abs(n) < 1024 or unit == units[-1]:
                return f"{n:,.1f} {unit}" if unit != "B" else f"{n:,.0f} B"
            n /= 1024
        return f"{n:,.1f} TB"

    @staticmethod
    def _fmt_rate(value):
        n = float(value or 0)
        if n < 1024: return f"{n:,.1f} B/s"
        if n < 1024 * 1024: return f"{n / 1024:,.1f} KB/s"
        return f"{n / (1024 * 1024):,.2f} MB/s"

    def refresh(self, dashboard, flows):
        self.dashboard = dashboard or {}
        self.flows = list(flows or [])
        d = self.dashboard
        self.metric_labels["bytes"].setText(self._fmt_bytes(d.get("bytes", d.get("total_bytes", 0))))
        self.metric_labels["pps"].setText(f"{float(d.get('packets_per_second', d.get('pps', 0)) or 0):,.1f}")
        self.metric_labels["bps"].setText(self._fmt_rate(d.get("bytes_per_second", d.get("bps", 0))))
        self.metric_labels["rx"].setText(self._fmt_rate(d.get("rx_bytes_per_second", d.get("rxps", 0))))
        self.metric_labels["tx"].setText(self._fmt_rate(d.get("tx_bytes_per_second", d.get("txps", 0))))

        protocols = Counter()
        for flow in self.flows:
            protocols[str(flow.get("protocol", "OTHER")).upper()] += int(flow.get("packets", 0) or 0)
        total = sum(protocols.values()) or 1
        self.proto_table.setRowCount(len(protocols))
        for i, (proto, count) in enumerate(protocols.most_common()):
            vals = (proto, f"{count:,}", f"{count / total * 100:.1f}%")
            for j, value in enumerate(vals): self.proto_table.setItem(i, j, QtWidgets.QTableWidgetItem(str(value)))

        rows = sorted(self.flows, key=lambda x: int(x.get("packets", 0) or 0), reverse=True)[:80]
        self.flow_table.setRowCount(len(rows))
        for i, flow in enumerate(rows):
            vals = (
                f"{flow.get('src_ip', '—')}:{flow.get('src_port', '—')}",
                f"{flow.get('dst_ip', '—')}:{flow.get('dst_port', '—')}",
                str(flow.get("protocol", "—")),
                f"{int(flow.get('packets', 0) or 0):,}",
                self._fmt_bytes(flow.get("bytes", 0)),
                str(flow.get("duration", flow.get("duration_s", "—"))),
            )
            for j, value in enumerate(vals): self.flow_table.setItem(i, j, QtWidgets.QTableWidgetItem(str(value)))


class HostExplorerDialog(QtWidgets.QDialog):
    def __init__(self, dashboard=None, flows=None, parent=None, *, focus_host=None, graph_callback=None):
        super().__init__(parent)
        self.setWindowTitle("NEXARIS // Host Explorer")
        self.resize(1000, 650)
        self.dashboard = dashboard or {}
        self.flows = list(flows or [])
        self.graph_callback = graph_callback
        self._visible_hosts = []
        self._build()
        self.refresh(self.dashboard, self.flows)
        if focus_host:
            self.set_focus_host(focus_host)

    def _build(self):
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 14)
        root.setSpacing(10)
        title = QtWidgets.QLabel("HOST EXPLORER"); title.setObjectName("pageTitle"); root.addWidget(title)
        hint = QtWidgets.QLabel("Observed endpoints and their passive traffic relationships")
        hint.setObjectName("panelHint"); root.addWidget(hint)
        self.search = QtWidgets.QLineEdit(); self.search.setPlaceholderText("FILTER IP / PROTOCOL / PORT...")
        self.search.textChanged.connect(self._apply_filter); root.addWidget(self.search)
        self.table = QtWidgets.QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(["HOST", "FLOWS", "PACKETS", "BYTES", "TX", "RX", "PORTS", "PROTOCOLS"])
        self.table.horizontalHeader().setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        root.addWidget(self.table, 1)
        buttons = QtWidgets.QHBoxLayout(); buttons.addStretch()
        graph = QtWidgets.QPushButton("SHOW IN GRAPH"); graph.clicked.connect(self._show_in_graph); buttons.addWidget(graph)
        close = QtWidgets.QPushButton("CLOSE"); close.clicked.connect(self.close); buttons.addWidget(close)
        root.addLayout(buttons)

    @staticmethod
    def _fmt_bytes(value):
        n = float(value or 0); units = ("B", "KB", "MB", "GB", "TB")
        for unit in units:
            if abs(n) < 1024 or unit == units[-1]:
                return f"{n:,.1f} {unit}" if unit != "B" else f"{n:,.0f} B"
            n /= 1024
        return f"{n:,.1f} TB"

    def refresh(self, dashboard, flows):
        self.dashboard = dashboard or {}; self.flows = list(flows or [])
        self._host_rows = []
        hosts = defaultdict(lambda: {"flows": 0, "packets": 0, "bytes": 0, "tx": 0, "rx": 0, "ports": set(), "protocols": Counter()})
        for flow in self.flows:
            src = str(flow.get("src_ip") or ""); dst = str(flow.get("dst_ip") or "")
            packets = int(flow.get("packets", 0) or 0); bytes_ = int(flow.get("bytes", 0) or 0)
            proto = str(flow.get("protocol", "OTHER")).upper()
            sport, dport = flow.get("src_port"), flow.get("dst_port")
            for host in (src, dst):
                if not host: continue
                hosts[host]["flows"] += 1; hosts[host]["packets"] += packets; hosts[host]["bytes"] += bytes_; hosts[host]["protocols"][proto] += packets
            if src:
                hosts[src]["tx"] += packets; hosts[src]["ports"].add(str(dport or "—"))
            if dst:
                hosts[dst]["rx"] += packets; hosts[dst]["ports"].add(str(sport or "—"))
        for host, item in hosts.items():
            self._host_rows.append((host, item))
        self._host_rows.sort(key=lambda x: x[1]["packets"], reverse=True)
        self._apply_filter()

    def _apply_filter(self):
        query = self.search.text().strip().lower() if hasattr(self, "search") else ""
        rows = []
        for host, item in self._host_rows:
            hay = " ".join([host, *item["protocols"].keys(), *item["ports"]]).lower()
            if query and query not in hay: continue
            rows.append((host, item))
        self._visible_hosts = rows
        self.table.setRowCount(len(rows))
        for i, (host, item) in enumerate(rows):
            vals = (
                host, f"{item['flows']:,}", f"{item['packets']:,}", self._fmt_bytes(item['bytes']),
                f"{item['tx']:,}", f"{item['rx']:,}", ", ".join(sorted(item['ports'])[:12]) or "—",
                ", ".join(f"{k}:{v:,}" for k, v in item['protocols'].most_common()) or "—",
            )
            for j, value in enumerate(vals): self.table.setItem(i, j, QtWidgets.QTableWidgetItem(str(value)))

    def set_focus_host(self, host: str) -> None:
        self.search.setText(str(host or ""))
        if self.table.rowCount():
            self.table.selectRow(0)

    def _show_in_graph(self) -> None:
        row = self.table.currentRow()
        if row < 0 or row >= len(self._visible_hosts):
            return
        host = self._visible_hosts[row][0]
        if self.graph_callback:
            # Host Explorer only owns the observed address; Graph resolves the real stable host ID.
            self.graph_callback(None, host)
