"""Asynchronous typed client for the NEXARIS Investigation Graph API."""
from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import time
import urllib.parse
import urllib.request
from typing import Any, Callable

from PySide6 import QtCore

from .investigation_graph_models import GraphResponse


LOGGER = logging.getLogger(__name__)
GRAPH_TIMEOUT_SECONDS = 2.0


@dataclass(frozen=True, slots=True)
class GraphFetchResult:
    response: GraphResponse
    capture_status: str
    latency_ms: float


class InvestigationGraphClient:
    def __init__(
        self,
        api_base: str,
        *,
        timeout: float = GRAPH_TIMEOUT_SECONDS,
        opener: Callable[..., Any] | None = None,
    ):
        self.api_base = str(api_base).rstrip("/")
        self.timeout = max(0.1, float(timeout))
        self._opener = opener or urllib.request.urlopen

    def _json(self, path: str, parameters: dict[str, Any] | None = None) -> Any:
        url = self.api_base + path
        if parameters:
            query = urllib.parse.urlencode({
                key: value for key, value in parameters.items()
                if value not in (None, "", "ALL")
            })
            if query:
                url += "?" + query
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with self._opener(request, timeout=self.timeout) as response:
            return json.loads(response.read().decode("utf-8"))

    def fetch(self, *, focus_id: str | None = None, depth: int = 3) -> GraphFetchResult:
        depth = max(1, min(int(depth), 6))
        started = time.perf_counter()
        LOGGER.info("Investigation Graph API request started focus=%s depth=%s", focus_id or "ALL", depth)
        payload = self._json(
            "/api/v1/investigation/graph",
            {"focus_id": focus_id, "depth": depth},
        )
        response = GraphResponse.from_dict(payload)
        capture_status = "UNKNOWN"
        try:
            dashboard = self._json("/api/v1/dashboard")
            if isinstance(dashboard, dict):
                capture_status = str(dashboard.get("capture_status") or "UNKNOWN").upper()
        except (OSError, TimeoutError, ValueError, json.JSONDecodeError):
            capture_status = "LAST_SNAPSHOT"
        latency = (time.perf_counter() - started) * 1000.0
        LOGGER.info(
            "Investigation Graph API request completed focus=%s nodes=%d edges=%d latency_ms=%.2f",
            focus_id or "ALL",
            len(response.nodes),
            len(response.edges),
            latency,
        )
        return GraphFetchResult(response, capture_status, latency)


class GraphRequestWorker(QtCore.QThread):
    completed = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def __init__(self, client: InvestigationGraphClient, focus_id: str | None, depth: int, parent=None):
        super().__init__(parent)
        self.client = client
        self.focus_id = focus_id
        self.depth = depth

    def run(self) -> None:
        try:
            self.completed.emit(self.client.fetch(focus_id=self.focus_id, depth=self.depth))
        except (OSError, TimeoutError, ValueError, json.JSONDecodeError) as error:
            LOGGER.warning("Investigation Graph API request failed: %s", error)
            self.failed.emit(str(error))
        except Exception as error:
            LOGGER.exception("Unexpected Investigation Graph client failure")
            self.failed.emit(f"Unexpected Graph client error: {error}")


class JsonRequestWorker(QtCore.QThread):
    """Small compatibility worker for existing read-only Workspace endpoints."""

    completed = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def __init__(self, url: str, timeout: float = 1.2, parent=None):
        super().__init__(parent)
        self.url = url
        self.timeout = timeout

    def run(self) -> None:
        try:
            request = urllib.request.Request(self.url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                self.completed.emit(json.loads(response.read().decode("utf-8")))
        except (OSError, TimeoutError, ValueError, json.JSONDecodeError) as error:
            self.failed.emit(str(error))
        except Exception as error:
            LOGGER.exception("Unexpected Investigation Workspace request failure")
            self.failed.emit(f"Unexpected API error: {error}")