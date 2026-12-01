"""NEXARIS Network Security presentation module.

The module receives telemetry from the Workbench background API worker.
It never performs blocking HTTP requests on the Qt GUI thread.
"""
from __future__ import annotations

import json
import webbrowser
from typing import Any, Callable


class NetworkSecurityModule:
    def __init__(
        self,
        QtCore: Any,
        QtWidgets: Any,
        base_url: str,
        start_capture: Callable[[], None],
    ):
        self.QtCore = QtCore
        self.QtWidgets = QtWidgets
        self.base_url = base_url.rstrip("/")
        self.start_capture = start_capture
        self.page = QtWidgets.QWidget()
        self._build()

    def stop(self) -> None:
        """Compatibility hook; telemetry polling belongs to Workbench."""
        return None

    def set_capture_state(self, running: bool) -> None:
        if not hasattr(self, "start_button"):
            return
        self.start_button.setText("Stop Live Capture" if running else "Start Live Capture")
        self.status.setText("CAPTURING" if running else "API / capture stopped")

    def _build(self) -> None:
        W = self.QtWidgets
        layout = W.QVBoxLayout(self.page)
        layout.setContentsMargins(24, 20, 24, 20)

        header = W.QHBoxLayout()
        self.title = W.QLabel("NEXARIS Network Security")
        self.title.setObjectName("sectionTitle")
        header.addWidget(self.title)
        header.addStretch()

        self.status = W.QLabel("API: waiting")
        header.addWidget(self.status)

        self.start_button = W.QPushButton("Start Live Capture")
        self.start_button.clicked.connect(self.start_capture)
        header.addWidget(self.start_button)

        soc = W.QPushButton("Open Web SOC")
        soc.clicked.connect(lambda: self._open_url(self.base_url + "/api/v1/soc"))
        header.addWidget(soc)
        layout.addLayout(header)

        cards = W.QHBoxLayout()
        self.card_values = {}
        for key, label in (
            ("packets", "Packets"),
            ("bytes", "Bytes"),
            ("flows", "Flows"),
            ("alerts", "Alerts"),
            ("incidents", "Incidents"),
            ("events", "Security events"),
        ):
            frame = W.QFrame()
            frame.setObjectName("card")
            box = W.QVBoxLayout(frame)
            name = W.QLabel(label)
            name.setObjectName("muted")
            value = W.QLabel("—")
            value.setObjectName("metric")
            box.addWidget(name)
            box.addWidget(value)
            cards.addWidget(frame)
            self.card_values[key] = value
        layout.addLayout(cards)

        self.tabs = W.QTabWidget()
        self.flow_table = self._table(
            ("Protocol", "Flow", "Packets", "Bytes", "State", "Application", "TLS SNI")
        )
        self.event_table = self._table(
            ("Time", "Severity", "Event", "Source", "Destination", "Evidence")
        )
        self.sni_table = self._table(
            ("SNI", "Flows", "Packets", "Bytes", "Destinations", "Fingerprint")
        )
        self.server_table = self._table(
            ("Server", "ID", "Configured ports", "New ports", "New protocols")
        )

        self.tabs.addTab(self.flow_table, "Flows")
        self.tabs.addTab(self.event_table, "Security Events")
        self.tabs.addTab(self.sni_table, "TLS / SNI")
        self.tabs.addTab(self.server_table, "Servers")
        layout.addWidget(self.tabs, 1)

        self.platform = W.QLabel("NEXARIS v48.1 • defensive mode")
        self.platform.setObjectName("muted")
        layout.addWidget(self.platform)

        self.health = W.QPlainTextEdit()
        self.health.setReadOnly(True)
        self.health.setMaximumHeight(150)
        self.health.setPlaceholderText(
            "Analyzer health will appear here when the local API is online."
        )
        layout.addWidget(self.health)

    def _table(self, headers: tuple[str, ...]):
        W = self.QtWidgets
        table = W.QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setEditTriggers(
            W.QAbstractItemView.EditTrigger.NoEditTriggers
        )
        table.setSelectionBehavior(
            W.QAbstractItemView.SelectionBehavior.SelectRows
        )
        table.setAlternatingRowColors(True)
        table.verticalHeader().setVisible(False)
        table.setSortingEnabled(False)

        header = table.horizontalHeader()
        header.setStretchLastSection(True)
        # Avoid resizeColumnsToContents() on every refresh; it is expensive.
        for i in range(len(headers)):
            header.setSectionResizeMode(
                i, W.QHeaderView.ResizeMode.Interactive
            )
        return table

    def _open_url(self, url: str) -> None:
        webbrowser.open(url)

    @staticmethod
    def _text(value: Any) -> str:
        if value is None:
            return "—"
        if isinstance(value, (dict, list)):
            return json.dumps(value, ensure_ascii=False, default=str)
        return str(value)

    def _fill(self, table: Any, rows: list[list[Any]]) -> None:
        W = self.QtWidgets
        table.setUpdatesEnabled(False)
        table.blockSignals(True)
        table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, value in enumerate(row):
                table.setItem(r, c, W.QTableWidgetItem(self._text(value)))
        table.blockSignals(False)
        table.setUpdatesEnabled(True)

    def apply_snapshot(self, snapshot: dict[str, Any]) -> None:
        """Apply already-fetched telemetry without network I/O."""
        if not isinstance(snapshot, dict):
            return

        dashboard = snapshot.get("dashboard")
        flows = snapshot.get("flows") or []
        events = snapshot.get("events") or []
        sni = snapshot.get("sni") or []
        servers = snapshot.get("servers") or []
        health = snapshot.get("health")
        platform = snapshot.get("platform") or {}

        if not isinstance(dashboard, dict):
            self.status.setText("API: offline / no dashboard telemetry")
            self.platform.setText("NEXARIS // dashboard telemetry unavailable")
            for value in self.card_values.values():
                value.setText("—")
            self._fill(self.flow_table, [])
            self._fill(self.event_table, [])
            self._fill(self.sni_table, [])
            self._fill(self.server_table, [])
            if health is not None:
                self.health.setPlainText(json.dumps(health, ensure_ascii=False, indent=2, default=str))
            return

        self.status.setText("API: online")
        self.platform.setText(
            f"{platform.get('name', 'NEXARIS Cyber Defense Platform')} "
            f"v{platform.get('version', '48.1')} • "
            f"{platform.get('mode', 'defensive')} mode"
        )

        self.card_values["packets"].setText(
            self._text(dashboard.get("packets", 0))
        )
        self.card_values["bytes"].setText(
            self._text(dashboard.get("bytes", 0))
        )
        self.card_values["flows"].setText(
            self._text(dashboard.get("flows", 0))
        )
        self.card_values["alerts"].setText(
            self._text(dashboard.get("alerts", 0))
        )
        self.card_values["incidents"].setText(
            self._text(dashboard.get("incidents", 0))
        )

        events_count = dashboard.get("security_events", {})
        if isinstance(events_count, dict):
            total_events = sum(int(v or 0) for v in events_count.values() if str(v).strip().lstrip("-").isdigit())
        else:
            try:
                total_events = int(events_count or 0)
            except (TypeError, ValueError):
                total_events = 0
        self.card_values["events"].setText(str(total_events))

        # Only update the currently visible tab. Hidden 500-row tables do not
        # need to be rebuilt every telemetry cycle.
        current_tab = self.tabs.currentIndex()

        if current_tab == 0:
            flow_rows = [
                [
                    x.get("protocol"),
                    f"{x.get('src_ip')}:{x.get('src_port')} ↔ "
                    f"{x.get('dst_ip')}:{x.get('dst_port')}",
                    x.get("packets"),
                    x.get("bytes"),
                    x.get("state"),
                    x.get("application"),
                    x.get("tls_sni"),
                ]
                for x in flows[:200]
            ]
            self._fill(self.flow_table, flow_rows)

        elif current_tab == 1:
            event_rows = []
            for x in events[:200]:
                evidence = "; ".join(map(str, x.get("evidence", [])))
                event_rows.append([
                    x.get("timestamp") or x.get("created_at"),
                    x.get("severity", "INFO"),
                    x.get("event_type") or x.get("kind"),
                    x.get("source_ip"),
                    x.get("destination_ip"),
                    evidence,
                ])
            self._fill(self.event_table, event_rows)

        elif current_tab == 2:
            sni_rows = [
                [
                    x.get("sni"),
                    x.get("flows"),
                    x.get("packets"),
                    x.get("bytes"),
                    ", ".join(str(y[0] if isinstance(y, (list, tuple)) and y else y) for y in x.get("destinations", [])[:10]),
                    ", ".join(
                        str(y[0] if isinstance(y, (list, tuple)) and y else y)
                        for y in x.get("tls_fingerprints", [])[:5]
                    ),
                ]
                for x in sni[:200]
            ]
            self._fill(self.sni_table, sni_rows)

        elif current_tab == 3:
            server_rows = []
            for x in servers[:100]:
                cfg = x.get("configured") or {}
                server_rows.append([
                    cfg.get("name") or x.get("server_id"),
                    x.get("server_id"),
                    ", ".join(map(str, cfg.get("ports", []))),
                    ", ".join(map(str, x.get("new_ports", []))) or "none",
                    ", ".join(map(str, x.get("new_protocols", []))) or "none",
                ])
            self._fill(self.server_table, server_rows)

        if health is not None:
            self.health.setPlainText(
                json.dumps(health, ensure_ascii=False, indent=2, default=str)
            )
