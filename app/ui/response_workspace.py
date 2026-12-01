"""NEXARIS Response Workspace (controlled response workflow UI).

Presentation-only widget for the controlled response domain. It renders the
read-only playbook catalog and the recorded response-action ledger from the local
API, and exposes the maker-checker transitions (request, approve, reject,
execute, verify, cancel) plus an observed blast-radius lookup.

The platform never enforces an action on the network: execution is a manually
performed step that is recorded, and the UI states this explicitly.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from PySide6 import QtCore, QtWidgets


class _GetWorker(QtCore.QThread):
    """Fetch a single read-only JSON endpoint."""

    completed = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def __init__(self, url: str, timeout: float = 2.0, parent=None):
        super().__init__(parent)
        self.url = url
        self.timeout = timeout

    def run(self) -> None:
        try:
            request = urllib.request.Request(self.url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read().decode("utf-8")
                self.completed.emit(json.loads(body) if body else {})
        except Exception as error:  # pragma: no cover - network dependent
            self.failed.emit(str(error))


class _LoadWorker(QtCore.QThread):
    """Fetch the read-only response snapshot (playbooks + actions)."""

    completed = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def __init__(self, api_base: str, timeout: float = 2.0, parent=None):
        super().__init__(parent)
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout

    def _get(self, path: str):
        request = urllib.request.Request(self.api_base + path, headers={"Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            body = response.read().decode("utf-8")
            return json.loads(body) if body else {}

    def run(self) -> None:
        try:
            payload = {
                "playbooks": self._get("/api/v1/response/playbooks"),
                "actions": self._get("/api/v1/response/actions"),
            }
            self.completed.emit(payload)
        except Exception as error:  # pragma: no cover - network dependent
            self.failed.emit(str(error))


class _PostWorker(QtCore.QThread):
    """Perform a single maker-checker transition."""

    completed = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def __init__(self, api_base: str, path: str, payload: dict | None = None, timeout: float = 2.0, parent=None):
        super().__init__(parent)
        self.api_base = api_base.rstrip("/")
        self.path = path
        self.payload = payload
        self.timeout = timeout

    def run(self) -> None:
        try:
            data = None
            headers = {"Accept": "application/json"}
            if self.payload is not None:
                data = json.dumps(self.payload, ensure_ascii=False).encode("utf-8")
                headers["Content-Type"] = "application/json"
            request = urllib.request.Request(self.api_base + self.path, data=data, headers=headers, method="POST")
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read().decode("utf-8")
                self.completed.emit(json.loads(body) if body else {})
        except urllib.error.HTTPError as error:  # pragma: no cover - network dependent
            try:
                detail = json.loads(error.read().decode("utf-8"))
                self.failed.emit(str(detail.get("error") or error))
            except Exception:
                self.failed.emit(str(error))
        except Exception as error:  # pragma: no cover - network dependent
            self.failed.emit(str(error))


class ResponseWorkspace(QtWidgets.QWidget):
    """Self-contained controlled-response workspace."""

    changed = QtCore.Signal()

    ACTION_COLUMNS = ["ACTION", "TYPE", "TARGET", "RISK", "STATUS", "REQUESTED BY", "OUTCOME"]
    PLAYBOOK_COLUMNS = ["PLAYBOOK", "TITLE", "RESPONSE ACTIONS", "MAX RISK", "APPROVAL"]

    def __init__(self, api_base: str, parent=None, *, auto_refresh: bool = True):
        super().__init__(parent)
        self.api_base = api_base.rstrip("/")
        self._actions: list[dict] = []
        self._playbooks: list[dict] = []
        self._visible_actions: list[dict] = []
        self._action_types: list[str] = []
        self._selected_action_id: str | None = None
        self._workers: list[QtCore.QThread] = []
        self._loading = False
        self._build()
        if auto_refresh:
            self._timer = QtCore.QTimer(self)
            self._timer.setInterval(2000)
            self._timer.timeout.connect(self.refresh)
            self._timer.start()
            self.refresh()

    # ---- construction -------------------------------------------------
    def _build(self) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)

        head = QtWidgets.QHBoxLayout()
        title = QtWidgets.QLabel("RESPONSE WORKFLOW")
        title.setObjectName("pageTitle")
        head.addWidget(title)
        head.addStretch()
        self.status = QtWidgets.QLabel("● WAITING FOR TELEMETRY")
        self.status.setObjectName("topStatus")
        head.addWidget(self.status)
        root.addLayout(head)

        hint = QtWidgets.QLabel(
            "Controlled, auditable response. The platform never enforces an action on the network: "
            "execution is a manually performed step that is recorded, and high-risk actions require "
            "maker-checker approval."
        )
        hint.setObjectName("pageSubtitle")
        hint.setWordWrap(True)
        root.addWidget(hint)

        tools = QtWidgets.QHBoxLayout()
        refresh = QtWidgets.QPushButton("REFRESH")
        refresh.setObjectName("secondary")
        refresh.clicked.connect(self.refresh)
        tools.addWidget(refresh)
        request = QtWidgets.QPushButton("REQUEST ACTION")
        request.setObjectName("primary")
        request.clicked.connect(self._request_action)
        tools.addWidget(request)
        blast = QtWidgets.QPushButton("BLAST RADIUS")
        blast.clicked.connect(self._blast_radius)
        tools.addWidget(blast)
        tools.addStretch()
        root.addLayout(tools)

        tabs = QtWidgets.QTabWidget()
        tabs.addTab(self._build_actions_tab(), "ACTIONS")
        tabs.addTab(self._build_playbooks_tab(), "PLAYBOOKS")
        root.addWidget(tabs, 1)

    def _build_actions_tab(self) -> QtWidgets.QWidget:
        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)

        left = QtWidgets.QFrame()
        left.setObjectName("panelCard")
        ll = QtWidgets.QVBoxLayout(left)
        self.action_table = QtWidgets.QTableWidget(0, len(self.ACTION_COLUMNS))
        self.action_table.setHorizontalHeaderLabels(self.ACTION_COLUMNS)
        self.action_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.action_table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.action_table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.action_table.setAlternatingRowColors(True)
        self.action_table.horizontalHeader().setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.action_table.itemSelectionChanged.connect(self._action_selected)
        ll.addWidget(self.action_table, 1)
        split.addWidget(left)

        right = QtWidgets.QFrame()
        right.setObjectName("panelCard")
        rl = QtWidgets.QVBoxLayout(right)
        rt = QtWidgets.QLabel("ACTION DETAILS")
        rt.setObjectName("panelTitle")
        rl.addWidget(rt)
        self.action_detail = QtWidgets.QTextEdit()
        self.action_detail.setReadOnly(True)
        self.action_detail.setPlaceholderText("Select a recorded action to inspect its lifecycle.")
        rl.addWidget(self.action_detail, 1)

        row = QtWidgets.QHBoxLayout()
        self.btn_approve = QtWidgets.QPushButton("APPROVE")
        self.btn_approve.clicked.connect(lambda: self._transition("approve", "Approval note:", "note"))
        row.addWidget(self.btn_approve)
        self.btn_reject = QtWidgets.QPushButton("REJECT")
        self.btn_reject.clicked.connect(lambda: self._transition("reject", "Rejection reason:", "reason"))
        row.addWidget(self.btn_reject)
        self.btn_execute = QtWidgets.QPushButton("MARK EXECUTED")
        self.btn_execute.clicked.connect(lambda: self._transition("execute", "Execution note:", "note"))
        row.addWidget(self.btn_execute)
        self.btn_verify = QtWidgets.QPushButton("VERIFY")
        self.btn_verify.clicked.connect(self._verify)
        row.addWidget(self.btn_verify)
        self.btn_cancel = QtWidgets.QPushButton("CANCEL")
        self.btn_cancel.clicked.connect(lambda: self._transition("cancel", "Cancellation reason:", "reason"))
        row.addWidget(self.btn_cancel)
        row.addStretch()
        rl.addLayout(row)
        split.addWidget(right)
        split.setSizes([820, 520])
        self._update_buttons()
        return split

    def _build_playbooks_tab(self) -> QtWidgets.QWidget:
        panel = QtWidgets.QFrame()
        panel.setObjectName("panelCard")
        layout = QtWidgets.QVBoxLayout(panel)
        note = QtWidgets.QLabel("Read-only catalog. Investigation steps reuse the existing detection playbooks.")
        note.setObjectName("panelHint")
        note.setWordWrap(True)
        layout.addWidget(note)
        self.playbook_table = QtWidgets.QTableWidget(0, len(self.PLAYBOOK_COLUMNS))
        self.playbook_table.setHorizontalHeaderLabels(self.PLAYBOOK_COLUMNS)
        self.playbook_table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.playbook_table.setAlternatingRowColors(True)
        self.playbook_table.horizontalHeader().setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.playbook_table, 1)
        return panel

    # ---- data ---------------------------------------------------------
    def _launch(self, worker: QtCore.QThread) -> QtCore.QThread:
        self._workers.append(worker)
        worker.finished.connect(lambda w=worker: self._forget(w))
        worker.start()
        return worker

    def _forget(self, worker: QtCore.QThread) -> None:
        try:
            self._workers.remove(worker)
        except ValueError:
            pass

    def shutdown(self) -> None:
        """Stop background work. Called by the host window on close."""
        timer = getattr(self, "_timer", None)
        if timer is not None:
            timer.stop()
        for worker in list(self._workers):
            try:
                if worker.isRunning():
                    worker.wait(1500)
            except Exception:
                pass
        self._workers.clear()

    def refresh(self) -> None:
        if self._loading:
            return
        self._loading = True
        worker = _LoadWorker(self.api_base, parent=self)
        worker.completed.connect(self._on_loaded)
        worker.failed.connect(self._on_failed)
        worker.finished.connect(lambda: setattr(self, "_loading", False))
        self._launch(worker)

    def render_snapshot(self, data: dict) -> None:
        """Render a pre-fetched snapshot. Used by tests and by the API worker."""
        data = data if isinstance(data, dict) else {}
        playbooks = data.get("playbooks") or {}
        if isinstance(playbooks, dict):
            self._action_types = sorted((playbooks.get("action_types") or {}).keys()) if isinstance(playbooks.get("action_types"), dict) else sorted(
                str(item.get("action_type")) for item in (playbooks.get("action_types") or []) if isinstance(item, dict) and item.get("action_type")
            )
            self._playbooks = [item for item in (playbooks.get("playbooks") or []) if isinstance(item, dict)]
        actions = data.get("actions") or {}
        if isinstance(actions, dict):
            actions = actions.get("actions") or []
        self._actions = [item for item in (actions or []) if isinstance(item, dict)]
        self._populate_playbooks()
        self._populate_actions()
        self.status.setText(f"● LIVE DATA  // {len(self._actions):,} ACTIONS  // {len(self._playbooks):,} PLAYBOOKS" if (self._actions or self._playbooks) else "● EMPTY  // NO RECORDED ACTIONS")

    def _on_loaded(self, data) -> None:
        self.render_snapshot(data)

    def _on_failed(self, message: str) -> None:
        self.status.setText(f"● API UNAVAILABLE // {message}")

    def _populate_actions(self) -> None:
        self._visible_actions = list(self._actions)
        self.action_table.setUpdatesEnabled(False)
        try:
            self.action_table.setRowCount(len(self._visible_actions))
            for i, record in enumerate(self._visible_actions):
                values = [
                    record.get("action_id", "—"),
                    record.get("action_type", "—"),
                    record.get("target", "—"),
                    record.get("risk_level", "—"),
                    record.get("status", "—"),
                    record.get("requested_by", "—"),
                    record.get("verification_outcome") or "—",
                ]
                for j, value in enumerate(values):
                    self.action_table.setItem(i, j, QtWidgets.QTableWidgetItem(str(value)))
        finally:
            self.action_table.setUpdatesEnabled(True)
        self._update_buttons()

    def _populate_playbooks(self) -> None:
        self.playbook_table.setUpdatesEnabled(False)
        try:
            self.playbook_table.setRowCount(len(self._playbooks))
            for i, record in enumerate(self._playbooks):
                actions = record.get("response_actions") or []
                action_names = ", ".join(str(item.get("action_type", "?")) for item in actions if isinstance(item, dict))
                values = [
                    record.get("playbook_id", "—"),
                    record.get("title", "—"),
                    action_names or "—",
                    record.get("max_risk_level", "—"),
                    "REQUIRED" if record.get("requires_approval") else "NOT REQUIRED",
                ]
                for j, value in enumerate(values):
                    self.playbook_table.setItem(i, j, QtWidgets.QTableWidgetItem(str(value)))
        finally:
            self.playbook_table.setUpdatesEnabled(True)

    # ---- selection ----------------------------------------------------
    def _selected_action(self) -> dict | None:
        row = self.action_table.currentRow()
        if 0 <= row < len(self._visible_actions):
            return self._visible_actions[row]
        return None

    def _action_selected(self) -> None:
        record = self._selected_action()
        if record is None:
            self._selected_action_id = None
            self.action_detail.clear()
        else:
            self._selected_action_id = record.get("action_id")
            self.action_detail.setPlainText(json.dumps(record, ensure_ascii=False, indent=2, default=str))
        self._update_buttons()

    def _update_buttons(self) -> None:
        record = self._selected_action()
        status = str((record or {}).get("status") or "")
        pending = status == "PENDING_APPROVAL"
        approved = status == "APPROVED"
        executed = status == "EXECUTED"
        self.btn_approve.setEnabled(pending)
        self.btn_reject.setEnabled(pending)
        self.btn_cancel.setEnabled(pending or approved)
        self.btn_execute.setEnabled(approved)
        self.btn_verify.setEnabled(executed)

    # ---- transitions --------------------------------------------------
    def _request_action(self) -> None:
        if not self._action_types:
            self._action_types = ["MONITOR", "COLLECT_EVIDENCE", "NOTIFY_OWNER", "ESCALATE", "RESTRICT_SESSION", "BLOCK_INDICATOR", "ISOLATE_HOST"]
        action_type, ok = QtWidgets.QInputDialog.getItem(self, "Request Response Action", "Action type:", self._action_types, 0, False)
        if not ok or not action_type:
            return
        target, ok = QtWidgets.QInputDialog.getText(self, "Request Response Action", "Target (IP / host / indicator):")
        if not ok or not target.strip():
            return
        payload = {"action_type": action_type, "target": target.strip(), "requested_by": "local"}
        self._post("/api/v1/response/actions", payload)

    def _transition(self, verb: str, prompt: str, field: str) -> None:
        if not self._selected_action_id:
            return
        text, ok = QtWidgets.QInputDialog.getMultiLineText(self, verb.upper(), prompt)
        if not ok:
            return
        self._post(f"/api/v1/response/actions/{self._selected_action_id}/{verb}", {"actor": "local", field: text})

    def _verify(self) -> None:
        if not self._selected_action_id:
            return
        outcome, ok = QtWidgets.QInputDialog.getItem(
            self, "VERIFY", "Verification outcome:",
            ["SUCCESS", "FAILED", "INCONCLUSIVE", "UNKNOWN"], 0, False,
        )
        if not ok or not outcome:
            return
        note, _ = QtWidgets.QInputDialog.getText(self, "VERIFY", "Note (optional):")
        self._post(f"/api/v1/response/actions/{self._selected_action_id}/verify", {"actor": "local", "outcome": outcome, "note": note})

    def _post(self, path: str, payload: dict) -> None:
        worker = _PostWorker(self.api_base, path, payload, parent=self)
        worker.completed.connect(self._on_posted)
        worker.failed.connect(self._on_failed)
        self._launch(worker)

    def _on_posted(self, result) -> None:
        self.changed.emit()
        self.refresh()

    def _blast_radius(self) -> None:
        target, ok = QtWidgets.QInputDialog.getText(self, "Blast Radius", "Target (IP):")
        if not ok or not target.strip():
            return
        url = f"{self.api_base}/api/v1/response/blast-radius?target={urllib.parse.quote(target.strip())}"
        worker = _GetWorker(url, parent=self)
        worker.completed.connect(lambda data: self.action_detail.setPlainText(
            json.dumps({"blast_radius": data}, ensure_ascii=False, indent=2, default=str)))
        worker.failed.connect(self._on_failed)
        self._launch(worker)
