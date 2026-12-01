"""Typed asynchronous WHY DETECTED client and reusable forensic dialog."""
from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import time
import urllib.parse
import urllib.request
from typing import Any, Callable

from PySide6 import QtCore, QtWidgets


LOGGER = logging.getLogger(__name__)
SUPPORTED_TYPES = {"event", "detection", "alert", "incident"}
REQUIRED_KEYS = {
    "object", "detection", "explanation", "matched_conditions",
    "observed_values", "evidence", "context", "risk", "severity_chain",
    "security_chain", "timeline", "warnings",
}


@dataclass(frozen=True, slots=True)
class ExplanationResponse:
    payload: dict[str, Any]

    @classmethod
    def from_dict(cls, payload: Any) -> "ExplanationResponse":
        if not isinstance(payload, dict):
            raise ValueError("Explanation API response must be a JSON object")
        missing = REQUIRED_KEYS.difference(payload)
        if missing:
            raise ValueError("Explanation response is missing: " + ", ".join(sorted(missing)))
        if not isinstance(payload["object"], dict) or not isinstance(payload["explanation"], dict):
            raise ValueError("Explanation identity is malformed")
        for key in ("matched_conditions", "evidence", "severity_chain", "security_chain", "timeline", "warnings"):
            if not isinstance(payload[key], list):
                raise ValueError(f"Explanation field {key} must be an array")
        return cls(dict(payload))


@dataclass(frozen=True, slots=True)
class ExplanationFetchResult:
    response: ExplanationResponse
    latency_ms: float


class InvestigationExplanationClient:
    def __init__(self, api_base: str, *, timeout: float = 2.0, opener: Callable[..., Any] | None = None):
        self.api_base = str(api_base).rstrip("/")
        self.timeout = max(0.1, float(timeout))
        self._opener = opener or urllib.request.urlopen

    def fetch(self, node_id: str) -> ExplanationFetchResult:
        if ":" not in str(node_id):
            raise ValueError("Explanation focus must be type:id")
        object_type, object_id = str(node_id).split(":", 1)
        if object_type not in SUPPORTED_TYPES or not object_id:
            raise ValueError(f"Unsupported explanation focus: {node_id}")
        query = urllib.parse.urlencode({f"{object_type}_id": object_id})
        url = f"{self.api_base}/api/v1/investigation/explanation?{query}"
        started = time.perf_counter()
        LOGGER.info("Explanation API request started object=%s", node_id)
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with self._opener(request, timeout=self.timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
        result = ExplanationResponse.from_dict(payload)
        latency = (time.perf_counter() - started) * 1000.0
        LOGGER.info("Explanation API request completed object=%s latency_ms=%.2f", node_id, latency)
        return ExplanationFetchResult(result, latency)


class ExplanationRequestWorker(QtCore.QThread):
    completed = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def __init__(self, client: InvestigationExplanationClient, node_id: str, parent=None):
        super().__init__(parent)
        self.client = client
        self.node_id = node_id

    def run(self) -> None:
        try:
            self.completed.emit(self.client.fetch(self.node_id))
        except (OSError, TimeoutError, ValueError, json.JSONDecodeError) as error:
            LOGGER.warning("Explanation API request failed object=%s error=%s", self.node_id, error)
            self.failed.emit(str(error))
        except Exception as error:
            LOGGER.exception("Unexpected explanation client failure object=%s", self.node_id)
            self.failed.emit(f"Unexpected explanation error: {error}")


class DetectionExplanationDialog(QtWidgets.QDialog):
    navigate_requested = QtCore.Signal(str, str, object)
    graph_requested = QtCore.Signal(str)
    timeline_requested = QtCore.Signal(str, str, object)

    def __init__(self, api_base: str, node_id: str, parent=None, *, client=None):
        super().__init__(parent)
        self.api_base = api_base
        self.node_id = node_id
        self.client = client or InvestigationExplanationClient(api_base)
        self._worker: ExplanationRequestWorker | None = None
        self._payload: dict[str, Any] = {}
        self._build()
        self.refresh()

    def _build(self) -> None:
        self.setWindowTitle("NEXARIS // WHY DETECTED")
        self.resize(1180, 780)
        self.setMinimumSize(900, 620)
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(8)
        head = QtWidgets.QHBoxLayout()
        title = QtWidgets.QLabel("WHY DETECTED"); title.setObjectName("pageTitle"); head.addWidget(title)
        self.completeness = QtWidgets.QLabel("LOADING"); self.completeness.setObjectName("explanationCompleteness")
        head.addWidget(self.completeness); head.addStretch()
        self.status = QtWidgets.QLabel("◌ LOADING"); self.status.setObjectName("topStatus"); head.addWidget(self.status)
        root.addLayout(head)

        self.detection_title = QtWidgets.QLabel("Resolving existing detection context…")
        self.detection_title.setObjectName("panelTitle"); self.detection_title.setWordWrap(True)
        root.addWidget(self.detection_title)
        self.identity = QtWidgets.QLabel(); self.identity.setObjectName("panelHint"); self.identity.setWordWrap(True)
        root.addWidget(self.identity)

        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)
        left = QtWidgets.QWidget(); ll = QtWidgets.QVBoxLayout(left); ll.setContentsMargins(0, 0, 4, 0)
        ll.addWidget(QtWidgets.QLabel("SUMMARY // WHY THIS FIRED"))
        self.summary = QtWidgets.QPlainTextEdit(); self.summary.setReadOnly(True); self.summary.setMaximumHeight(110)
        ll.addWidget(self.summary)
        ll.addWidget(QtWidgets.QLabel("MATCHED CONDITIONS"))
        self.conditions = QtWidgets.QTableWidget(0, 5)
        self.conditions.setHorizontalHeaderLabels(["FIELD", "OPERATOR", "EXPECTED", "OBSERVED", "RESULT"])
        self.conditions.horizontalHeader().setStretchLastSection(True)
        self.conditions.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        ll.addWidget(self.conditions, 2)
        ll.addWidget(QtWidgets.QLabel("OBSERVED VALUES"))
        self.observed = QtWidgets.QPlainTextEdit(); self.observed.setReadOnly(True)
        ll.addWidget(self.observed, 2)
        split.addWidget(left)

        right = QtWidgets.QWidget(); rl = QtWidgets.QVBoxLayout(right); rl.setContentsMargins(4, 0, 0, 0)
        rl.addWidget(QtWidgets.QLabel("EVIDENCE & SECURITY CHAIN"))
        self.objects = QtWidgets.QListWidget()
        self.objects.itemDoubleClicked.connect(self._open_item)
        rl.addWidget(self.objects, 2)
        rl.addWidget(QtWidgets.QLabel("RISK / SEVERITY / CONTEXT"))
        self.context = QtWidgets.QPlainTextEdit(); self.context.setReadOnly(True)
        rl.addWidget(self.context, 2)
        rl.addWidget(QtWidgets.QLabel("WARNINGS"))
        self.warnings = QtWidgets.QPlainTextEdit(); self.warnings.setReadOnly(True); self.warnings.setObjectName("graphWarnings")
        self.warnings.setMaximumHeight(120)
        rl.addWidget(self.warnings)
        split.addWidget(right); split.setSizes([680, 460])
        root.addWidget(split, 1)

        actions = QtWidgets.QHBoxLayout()
        graph = QtWidgets.QPushButton("OPEN GRAPH"); graph.clicked.connect(lambda: self.graph_requested.emit(self.node_id)); actions.addWidget(graph)
        timeline = QtWidgets.QPushButton("OPEN TIMELINE")
        timeline.clicked.connect(self._timeline); actions.addWidget(timeline)
        refresh = QtWidgets.QPushButton("REFRESH"); refresh.clicked.connect(self.refresh); actions.addWidget(refresh)
        actions.addStretch()
        close = QtWidgets.QPushButton("CLOSE"); close.clicked.connect(self.close); actions.addWidget(close)
        root.addLayout(actions)

    def refresh(self) -> None:
        if self._worker and self._worker.isRunning():
            return
        self.status.setText("◌ LOADING")
        self._worker = ExplanationRequestWorker(self.client, self.node_id, self)
        self._worker.completed.connect(self._loaded)
        self._worker.failed.connect(self._failed)
        self._worker.finished.connect(lambda: setattr(self, "_worker", None))
        self._worker.start()

    def _loaded(self, result: ExplanationFetchResult) -> None:
        self._payload = result.response.payload
        explanation = self._payload["explanation"]
        detection = self._payload.get("detection") or {}
        completeness = str(explanation.get("completeness") or "LIMITED")
        self.completeness.setText(f"EXPLANATION {completeness}")
        self.status.setText(f"● READY // {result.latency_ms:.0f} ms")
        self.detection_title.setText(str(detection.get("title") or "Detection record unavailable"))
        self.identity.setText(
            f"Object: {self._payload['object'].get('id')}   "
            f"Detection: {detection.get('id') or 'not recorded'}   "
            f"Rule: {detection.get('rule_id') or 'not recorded'}   "
            f"Severity: {detection.get('severity') or 'not recorded'}   "
            f"Confidence: {detection.get('confidence') if detection.get('confidence') is not None else 'not recorded'}"
        )
        self.summary.setPlainText(str(explanation.get("summary") or "No explanation summary is available."))
        rows = self._payload["matched_conditions"]
        self.conditions.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            values = (
                row.get("field"), row.get("operator"), row.get("expected"),
                row.get("observed"), "MATCHED" if row.get("matched") else "NOT MATCHED",
            )
            for column, value in enumerate(values):
                self.conditions.setItem(row_index, column, QtWidgets.QTableWidgetItem(str(value)))
        self.observed.setPlainText(json.dumps(self._payload["observed_values"], ensure_ascii=False, indent=2, sort_keys=True, default=str))
        self.objects.clear()
        seen = set()
        for section, rows in (("EVIDENCE", self._payload["evidence"]), ("CHAIN", self._payload["security_chain"])):
            for row in rows:
                node_id = row.get("id")
                if not node_id or node_id in seen:
                    continue
                seen.add(node_id)
                item = QtWidgets.QListWidgetItem(f"{section}  //  {row.get('type','').upper()}  //  {row.get('label') or node_id}")
                item.setData(QtCore.Qt.ItemDataRole.UserRole, node_id)
                self.objects.addItem(item)
        context = {
            "risk": self._payload.get("risk"),
            "severity_chain": self._payload.get("severity_chain"),
            "context": self._payload.get("context"),
        }
        self.context.setPlainText(json.dumps(context, ensure_ascii=False, indent=2, sort_keys=True, default=str))
        warning_lines = [f"{row.get('code')}: {row.get('message')}" for row in self._payload["warnings"]]
        self.warnings.setPlainText("\n".join(warning_lines) or "No explanation warnings.")

    def _failed(self, message: str) -> None:
        self.status.setText("● API OFFLINE / ERROR")
        self.completeness.setText("EXPLANATION UNAVAILABLE")
        self.summary.setPlainText(f"Explanation API unavailable:\n{message}")

    def _open_item(self, item: QtWidgets.QListWidgetItem) -> None:
        node_id = str(item.data(QtCore.Qt.ItemDataRole.UserRole) or "")
        if ":" not in node_id:
            return
        object_type = node_id.split(":", 1)[0]
        action = {
            "packet": "packet_inspector", "flow": "flow_investigation",
            "host": "host_explorer", "event": "event_investigation",
            "alert": "alert_investigation", "incident": "incident_investigation",
            "case": "case_manager",
        }.get(object_type)
        if action:
            self.navigate_requested.emit(action, node_id, {})

    def _timeline(self) -> None:
        object_type = self.node_id.split(":", 1)[0]
        self.timeline_requested.emit(object_type, self.node_id, {})

    def closeEvent(self, event) -> None:
        if self._worker and self._worker.isRunning():
            self._worker.quit(); self._worker.wait(2500)
        super().closeEvent(event)