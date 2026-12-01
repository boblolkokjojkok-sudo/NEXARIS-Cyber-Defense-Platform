"""Lightweight real-time charts. Uses pyqtgraph when installed, with a QPainter
fallback so NEXARIS remains usable in minimal environments.
"""
from __future__ import annotations

from collections import deque


def build_activity_chart(QtCore, QtGui, QtWidgets):
    try:
        import pyqtgraph as pg
    except Exception:
        return _PainterChart(QtCore, QtGui, QtWidgets)

    class ActivityChart(pg.PlotWidget):
        def __init__(self):
            super().__init__()
            self.setObjectName("activityChart")
            self.setBackground("#070b18")
            self.showGrid(x=True, y=True, alpha=0.18)
            self.hideButtons()
            self.setMenuEnabled(False)
            self.getPlotItem().hideAxis("bottom")
            self.getPlotItem().hideAxis("left")
            self.curve = self.plot(pen=pg.mkPen("#b56cff", width=2.2))
            self.fill = pg.FillBetweenItem(
                self.curve,
                pg.PlotDataItem(pen=pg.mkPen("#244a70")),
                brush=pg.mkBrush(53, 217, 255, 28),
            )
            self.addItem(self.fill)
            self.points = deque([0.0] * 60, maxlen=60)
            self.setYRange(0, 100, padding=0)

        def push(self, value):
            self.points.append(float(value))
            vals = list(self.points)
            mx = max(max(vals), 1.0)
            self.curve.setData(vals)
            self.setYRange(0, mx * 1.15, padding=0)

    return ActivityChart()


class _PainterChart:
    def __new__(cls, QtCore, QtGui, QtWidgets):
        QFrame = QtWidgets.QFrame
        class Chart(QFrame):
            def __init__(self):
                super().__init__(); self.setObjectName("activityChart")
                self.points = deque([0.0] * 60, maxlen=60)
                self.setMinimumHeight(230)
            def push(self, value):
                self.points.append(float(value)); self.update()
            def paintEvent(self, event):
                p = QtGui.QPainter(self); p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
                r = self.rect().adjusted(12, 12, -12, -12)
                p.fillRect(r, QtGui.QColor("#070b18"))
                grid = QtGui.QPen(QtGui.QColor("#182844")); grid.setWidth(1); p.setPen(grid)
                for i in range(1, 5):
                    y = r.top() + r.height() * i / 5; p.drawLine(r.left(), int(y), r.right(), int(y))
                vals = list(self.points); mx = max(max(vals), 1.0)
                pts=[]
                for i,v in enumerate(vals):
                    x=r.left()+r.width()*i/max(1,len(vals)-1); y=r.bottom()-r.height()*v/mx
                    pts.append(QtCore.QPointF(x,y))
                if len(pts)>1:
                    p.setPen(QtGui.QPen(QtGui.QColor("#b56cff"),2)); p.drawPolyline(QtGui.QPolygonF(pts))
                    area=QtGui.QPolygonF(pts+[QtCore.QPointF(pts[-1].x(),r.bottom()),QtCore.QPointF(pts[0].x(),r.bottom())])
                    p.setPen(QtCore.Qt.PenStyle.NoPen); p.setBrush(QtGui.QColor(53,217,255,28)); p.drawPolygon(area)
                p.end()
        return Chart()
