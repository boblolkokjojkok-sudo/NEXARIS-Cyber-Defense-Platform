"""Reusable NEXARIS presentation widgets.

All widgets in this module are real Qt widgets so they can be inserted
directly into Qt layouts.
"""
from __future__ import annotations

from collections import deque

from PySide6 import QtCore, QtGui, QtWidgets


class MetricCard(QtWidgets.QFrame):
    clicked = QtCore.Signal()

    def mousePressEvent(self, event):
        if event.button() == QtCore.Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)


class MiniSpark(QtWidgets.QFrame):
    """Small, lightweight sparkline used inside metric cards.

    It intentionally uses QPainter instead of a full pyqtgraph plot because
    dozens of tiny plot widgets would add unnecessary overhead.
    """

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("spark")
        self.setMinimumHeight(22)
        self.setMaximumHeight(28)
        self.values = deque([0.0] * 18, maxlen=18)
        self.color = "#8b3dff"

    def push(self, value):
        try:
            value = max(0.0, float(value))
        except (TypeError, ValueError):
            value = 0.0
        self.values.append(value)
        self.update()

    def paintEvent(self, event):
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        rect = self.rect().adjusted(2, 4, -2, -3)
        maximum = max(max(self.values, default=1.0), 1.0)
        points = []
        count = max(1, len(self.values) - 1)
        for i, value in enumerate(self.values):
            x = rect.left() + rect.width() * i / count
            y = rect.bottom() - rect.height() * value / maximum
            points.append(QtCore.QPointF(x, y))
        painter.setPen(QtGui.QPen(QtGui.QColor(self.color), 1.5))
        if len(points) > 1:
            painter.drawPolyline(QtGui.QPolygonF(points))
        painter.end()


def make_metric(QtWidgetsIgnored, spec):
    """Build one metric card. The first argument is kept for API compatibility."""
    card = MetricCard()
    card.setObjectName("metricCard")
    card.setCursor(QtCore.Qt.CursorShape.PointingHandCursor)
    card.setMinimumHeight(112)
    accent_map = {"packets":"cyan", "traffic":"blue", "flows":"purple", "hosts":"cyan", "events":"magenta", "alerts":"amber", "incidents":"violet"}
    card.setProperty("accent", accent_map.get(spec.key, "purple"))
    layout = QtWidgets.QVBoxLayout(card)
    layout.setContentsMargins(10, 8, 10, 7)
    layout.setSpacing(4)

    header = QtWidgets.QHBoxLayout()
    icon = QtWidgets.QLabel(spec.icon)
    icon.setObjectName("metricIcon")
    header.addWidget(icon)
    title = QtWidgets.QLabel(spec.title.upper())
    title.setObjectName("cardLabel")
    header.addWidget(title)
    header.addStretch()
    layout.addLayout(header)

    value = QtWidgets.QLabel(spec.value)
    value.setObjectName("metricValue")
    layout.addWidget(value)

    delta = QtWidgets.QLabel(spec.delta + "   // " + spec.subtitle.upper())
    delta.setObjectName("metricDelta")
    layout.addWidget(delta)

    spark = MiniSpark(card)
    spark.color = {"packets":"#35d9ff", "traffic":"#4a7dff", "flows":"#8f35ff", "hosts":"#35d9ff", "events":"#ff20d9", "alerts":"#ffb84d", "incidents":"#b56cff"}.get(spec.key, "#8b3dff")
    layout.addWidget(spark)

    card.value_label = value
    card.delta_label = delta
    card.spark = spark
    card.key = spec.key
    return card
