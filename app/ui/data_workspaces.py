"""Reusable real-telemetry workspaces for the NEXARIS desktop UI.

These widgets are presentation-only. They render snapshots supplied by the
Workbench API worker and never invent telemetry.
"""
from __future__ import annotations

import json
from typing import Any, Callable

from PySide6 import QtCore, QtWidgets


class DataTableWorkspace(QtWidgets.QWidget):
    """Bounded searchable table with a JSON detail pane.

    ``records`` are plain dictionaries returned by the local API.  The widget
    deliberately keeps presentation generic so domain logic remains in the
    existing engines and API layer.
    """

    def __init__(self, title: str, subtitle: str, columns: list[str], *, parent=None,
                 row_builder: Callable[[dict], list[Any]] | None = None,
                 empty_text: str = "NO DATA"):
        super().__init__(parent)
        self._records: list[dict] = []
        self._visible: list[dict] = []
        self._row_builder = row_builder or (lambda x: list(x.values()))
        self._empty_text = empty_text
        self._build(title, subtitle, columns)

    def _build(self, title: str, subtitle: str, columns: list[str]) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)
        h = QtWidgets.QLabel(title.upper())
        h.setObjectName("pageTitle")
        root.addWidget(h)
        s = QtWidgets.QLabel(subtitle)
        s.setObjectName("pageSubtitle")
        root.addWidget(s)

        bar = QtWidgets.QHBoxLayout()
        self.status = QtWidgets.QLabel("● WAITING FOR TELEMETRY")
        self.status.setObjectName("topStatus")
        bar.addWidget(self.status)
        bar.addStretch()
        self.search = QtWidgets.QLineEdit()
        self.search.setPlaceholderText("FILTER ID / IP / TYPE / TEXT...")
        self.search.setMaximumWidth(420)
        self.search.textChanged.connect(self._apply_filter)
        bar.addWidget(self.search)
        root.addLayout(bar)

        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)
        left = QtWidgets.QFrame(); left.setObjectName("panelCard")
        ll = QtWidgets.QVBoxLayout(left)
        self.table = QtWidgets.QTableWidget(0, len(columns))
        self.table.setHorizontalHeaderLabels(columns)
        self.table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        if columns:
            self.table.horizontalHeader().setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._show_selected)
        ll.addWidget(self.table, 1)
        split.addWidget(left)

        right = QtWidgets.QFrame(); right.setObjectName("panelCard")
        rl = QtWidgets.QVBoxLayout(right)
        rt = QtWidgets.QLabel("OBJECT DETAILS")
        rt.setObjectName("panelTitle")
        rl.addWidget(rt)
        self.detail = QtWidgets.QTextEdit()
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText(self._empty_text)
        rl.addWidget(self.detail, 1)
        split.addWidget(right)
        split.setSizes([900, 500])
        root.addWidget(split, 1)

    def set_records(self, records: Any, *, status: str = "● LIVE DATA") -> None:
        if isinstance(records, dict):
            # Common API envelopes: choose the first list-like payload.
            candidates = [records.get(k) for k in ("items", "data", "records", "hosts", "processes", "packets", "events", "alerts", "incidents", "detections", "cases")]
            records = next((x for x in candidates if isinstance(x, list)), [])
        self._records = [x for x in (records or []) if isinstance(x, dict)]
        self.status.setText(status)
        self._apply_filter()

    def _apply_filter(self) -> None:
        q = self.search.text().strip().lower()
        if q:
            self._visible = [r for r in self._records if q in json.dumps(r, ensure_ascii=False, default=str).lower()]
        else:
            self._visible = list(self._records)
        self.table.setUpdatesEnabled(False)
        try:
            self.table.setRowCount(len(self._visible))
            for i, record in enumerate(self._visible):
                values = self._row_builder(record)
                for j, value in enumerate(values[: self.table.columnCount()]):
                    self.table.setItem(i, j, QtWidgets.QTableWidgetItem(str(value)))
        finally:
            self.table.setUpdatesEnabled(True)
        if not self._visible:
            self.detail.setPlainText(self._empty_text)

    def _show_selected(self) -> None:
        row = self.table.currentRow()
        if 0 <= row < len(self._visible):
            self.detail.setPlainText(json.dumps(self._visible[row], ensure_ascii=False, indent=2, default=str))

    def selected_record(self) -> dict | None:
        row = self.table.currentRow()
        return self._visible[row] if 0 <= row < len(self._visible) else None


def fmt_bytes(value: Any) -> str:
    try:
        n = float(value or 0)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:,.1f} {unit}" if unit != "B" else f"{n:,.0f} B"
        n /= 1024
    return f"{n:,.1f} TB"


def fmt_time(value: Any) -> str:
    try:
        from datetime import datetime, timezone
        return datetime.fromtimestamp(float(value), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return str(value or "—")
