"""Asynchronous GET-only client for Investigation Timeline 2.0."""
from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import time
import urllib.parse
import urllib.request
from typing import Any, Callable

from PySide6 import QtCore

from .investigation_timeline_models import TimelineResponse


LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class TimelineFetchResult:
    response: TimelineResponse
    latency_ms: float


class InvestigationTimelineClient:
    def __init__(self, api_base: str, *, timeout: float = 2.5, opener: Callable[..., Any] | None = None):
        self.api_base = str(api_base).rstrip("/")
        self.timeout = max(0.1, float(timeout))
        self._opener = opener or urllib.request.urlopen

    def fetch(self, **parameters: Any) -> TimelineFetchResult:
        query = urllib.parse.urlencode({
            key: value for key, value in parameters.items()
            if value not in (None, "", "ALL")
        })
        url = self.api_base + "/api/v1/investigation/timeline" + (f"?{query}" if query else "")
        started = time.perf_counter()
        LOGGER.info(
            "Investigation Timeline request started focus=%s limit=%s offset=%s",
            parameters.get("focus_id") or "ALL", parameters.get("limit", 100), parameters.get("offset", 0),
        )
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with self._opener(request, timeout=self.timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
        result = TimelineResponse.from_dict(payload)
        latency = (time.perf_counter() - started) * 1000.0
        LOGGER.info(
            "Investigation Timeline request completed events=%d latency_ms=%.2f",
            len(result.events), latency,
        )
        return TimelineFetchResult(result, latency)


class TimelineRequestWorker(QtCore.QThread):
    completed = QtCore.Signal(object)
    failed = QtCore.Signal(str)

    def __init__(self, client: InvestigationTimelineClient, parameters: dict[str, Any], parent=None):
        super().__init__(parent)
        self.client = client
        self.parameters = dict(parameters)

    def run(self) -> None:
        try:
            self.completed.emit(self.client.fetch(**self.parameters))
        except (OSError, TimeoutError, ValueError, json.JSONDecodeError) as error:
            LOGGER.warning("Investigation Timeline request failed: %s", error)
            self.failed.emit(str(error))
        except Exception as error:
            LOGGER.exception("Unexpected Investigation Timeline client failure")
            self.failed.emit(f"Unexpected Timeline client error: {error}")
