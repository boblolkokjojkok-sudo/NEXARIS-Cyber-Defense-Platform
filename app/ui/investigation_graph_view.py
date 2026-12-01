"""QGraphicsView renderer for the NEXARIS Investigation Graph."""
from __future__ import annotations

from PySide6 import QtCore, QtGui, QtWidgets

from .investigation_graph_models import GraphEdge, GraphLayoutEngine, GraphNode, GraphResponse


TYPE_COLORS = {
    "packet": "#35d9ff",
    "flow": "#4a7dff",
    "host": "#42d7b6",
    "process": "#9b8cff",
    "event": "#b56cff",
    "detection": "#d16cff",
    "alert": "#ffb84d",
    "incident": "#ff6b8f",
    "case": "#ff4da8",
    "evidence": "#9aa9c5",
}
SEVERITY_COLORS = {
    "INFO": "#7892b8",
    "LOW": "#35d9ff",
    "MEDIUM": "#ffb84d",
    "HIGH": "#ff6b8f",
    "CRITICAL": "#ff3f7f",
}
NODE_WIDTH = 190.0
NODE_HEIGHT = 76.0


class GraphNodeItem(QtWidgets.QGraphicsObject):
    clicked = QtCore.Signal(str)
    activated = QtCore.Signal(str)

    def __init__(self, node: GraphNode):
        super().__init__()
        self.node = node
        self.is_related = False
        self.is_dimmed = False
        self.is_focus = False
        self.setFlag(QtWidgets.QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setCursor(QtCore.Qt.CursorShape.PointingHandCursor)
        self.setToolTip(f"{node.type.upper()}\n{node.id}\n{node.label}")
        self.setZValue(10)

    def boundingRect(self) -> QtCore.QRectF:
        return QtCore.QRectF(0, 0, NODE_WIDTH, NODE_HEIGHT)

    def paint(self, painter, option, widget=None):
        painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        rect = self.boundingRect()
        border = QtGui.QColor(TYPE_COLORS.get(self.node.type, "#7183a7"))
        severity = QtGui.QColor(SEVERITY_COLORS.get(self.node.severity, "#7892b8"))
        background = QtGui.QColor("#0a1020")
        if self.isSelected():
            background = QtGui.QColor("#1a1740")
            border = QtGui.QColor("#ffffff")
        elif self.is_related:
            background = QtGui.QColor("#101a31")
        if self.is_dimmed:
            painter.setOpacity(0.24)
        pen = QtGui.QPen(border, 2.5 if self.isSelected() or self.is_focus else 1.4)
        painter.setPen(pen)
        painter.setBrush(background)
        painter.drawRoundedRect(rect.adjusted(1, 1, -1, -1), 6, 6)
        painter.fillRect(QtCore.QRectF(0, 0, 5, NODE_HEIGHT), severity)

        type_font = QtGui.QFont("Consolas", 8)
        type_font.setBold(True)
        painter.setFont(type_font)
        painter.setPen(border)
        painter.drawText(QtCore.QRectF(14, 8, 115, 18), self.node.type.upper())
        painter.setPen(severity)
        painter.drawText(QtCore.QRectF(130, 8, 50, 18), QtCore.Qt.AlignmentFlag.AlignRight, self.node.severity)

        label_font = QtGui.QFont("Segoe UI", 9)
        label_font.setBold(True)
        painter.setFont(label_font)
        painter.setPen(QtGui.QColor("#edf5ff"))
        label = painter.fontMetrics().elidedText(self.node.label, QtCore.Qt.TextElideMode.ElideRight, 160)
        painter.drawText(QtCore.QRectF(14, 31, 164, 20), label)

        painter.setFont(QtGui.QFont("Consolas", 7))
        painter.setPen(QtGui.QColor("#8190ad"))
        node_id = painter.fontMetrics().elidedText(self.node.id, QtCore.Qt.TextElideMode.ElideMiddle, 160)
        painter.drawText(QtCore.QRectF(14, 53, 164, 16), node_id)

    def mousePressEvent(self, event):
        self.clicked.emit(self.node.id)
        super().mousePressEvent(event)

    def mouseDoubleClickEvent(self, event):
        self.activated.emit(self.node.id)
        super().mouseDoubleClickEvent(event)


class GraphEdgeItem(QtWidgets.QGraphicsPathItem):
    def __init__(self, edge: GraphEdge):
        super().__init__()
        self.edge = edge
        self.is_related = False
        self.is_dimmed = False
        self.is_path = False
        self.setFlag(QtWidgets.QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setZValue(1)
        self.setToolTip(edge.relation)
        self.refresh_style()

    def refresh_style(self):
        color = "#50658f"
        width = 1.2
        if self.is_path:
            color, width = "#ffb84d", 3.2
        elif self.isSelected():
            color, width = "#ffffff", 2.8
        elif self.is_related:
            color, width = "#35d9ff", 2.2
        elif self.is_dimmed:
            color = "#25314d"
        pen = QtGui.QPen(QtGui.QColor(color), width)
        pen.setCosmetic(True)
        self.setPen(pen)

    def paint(self, painter, option, widget=None):
        painter.setOpacity(0.18 if self.is_dimmed and not self.is_path else 1.0)
        super().paint(painter, option, widget)


class InvestigationGraphView(QtWidgets.QGraphicsView):
    node_selected = QtCore.Signal(str)
    node_activated = QtCore.Signal(str)
    edge_selected = QtCore.Signal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("investigationGraphView")
        self.setScene(QtWidgets.QGraphicsScene(self))
        self.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        self.setViewportUpdateMode(QtWidgets.QGraphicsView.ViewportUpdateMode.MinimalViewportUpdate)
        self.setTransformationAnchor(QtWidgets.QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setResizeAnchor(QtWidgets.QGraphicsView.ViewportAnchor.AnchorViewCenter)
        self.setDragMode(QtWidgets.QGraphicsView.DragMode.ScrollHandDrag)
        self.setBackgroundBrush(QtGui.QColor("#060a14"))
        self.node_items: dict[str, GraphNodeItem] = {}
        self.edge_items: dict[tuple[str, str, str], GraphEdgeItem] = {}
        self._response = GraphResponse.empty()
        self._selected_node_id: str | None = None
        self._middle_pan = False
        self._last_pan = QtCore.QPoint()
        self.scene().selectionChanged.connect(self._scene_selection_changed)

    def set_graph(
        self,
        response: GraphResponse,
        *,
        visible_nodes: set[str] | frozenset[str] | None = None,
        visible_edges: set[tuple[str, str, str]] | frozenset[tuple[str, str, str]] | None = None,
        layout_mode: str = "hierarchical",
    ) -> None:
        self._response = response
        allowed_nodes = set(visible_nodes) if visible_nodes is not None else {node.id for node in response.nodes}
        allowed_edges = set(visible_edges) if visible_edges is not None else {edge.key for edge in response.edges}
        self.scene().clear()
        self.node_items.clear()
        self.edge_items.clear()
        positions = GraphLayoutEngine.positions(response, layout_mode)

        for node in response.nodes:
            if node.id not in allowed_nodes:
                continue
            item = GraphNodeItem(node)
            item.setPos(*positions.get(node.id, (0.0, 0.0)))
            item.is_focus = node.id == response.focus_id
            item.clicked.connect(self.select_node)
            item.activated.connect(self.node_activated)
            self.scene().addItem(item)
            self.node_items[node.id] = item

        for edge in response.edges:
            if edge.key not in allowed_edges or edge.source not in self.node_items or edge.target not in self.node_items:
                continue
            item = GraphEdgeItem(edge)
            source = self.node_items[edge.source].sceneBoundingRect().center()
            target = self.node_items[edge.target].sceneBoundingRect().center()
            path = QtGui.QPainterPath(source)
            distance = max(55.0, abs(target.x() - source.x()) * 0.45)
            path.cubicTo(
                QtCore.QPointF(source.x() + distance, source.y()),
                QtCore.QPointF(target.x() - distance, target.y()),
                target,
            )
            item.setPath(path)
            self.scene().addItem(item)
            self.edge_items[edge.key] = item

        if not self.node_items:
            message = self.scene().addText(
                "NO INVESTIGATION DATA\nNo related objects were found for the current focus/filter.",
                QtGui.QFont("Segoe UI", 11),
            )
            message.setDefaultTextColor(QtGui.QColor("#8295bb"))
        self.scene().setSceneRect(self.scene().itemsBoundingRect().adjusted(-80, -80, 80, 80))
        if response.focus_id in self.node_items:
            self.select_node(response.focus_id)
            self.center_node(response.focus_id)
        else:
            self.fit_graph()

    def select_node(self, node_id: str) -> None:
        if node_id not in self.node_items:
            return
        self._selected_node_id = node_id
        related_nodes = {node_id}
        related_edges = set()
        for key, edge_item in self.edge_items.items():
            if edge_item.edge.source == node_id or edge_item.edge.target == node_id:
                related_edges.add(key)
                related_nodes.update((edge_item.edge.source, edge_item.edge.target))
        self.scene().blockSignals(True)
        for current_id, item in self.node_items.items():
            item.setSelected(current_id == node_id)
            item.is_related = current_id in related_nodes and current_id != node_id
            item.is_dimmed = current_id not in related_nodes
            item.update()
        for key, item in self.edge_items.items():
            item.setSelected(False)
            item.is_path = False
            item.is_related = key in related_edges
            item.is_dimmed = key not in related_edges
            item.refresh_style()
            item.update()
        self.scene().blockSignals(False)
        self.node_selected.emit(node_id)

    def select_edge(self, key: tuple[str, str, str]) -> None:
        if key not in self.edge_items:
            return
        edge = self.edge_items[key].edge
        self._selected_node_id = None
        self.scene().blockSignals(True)
        for node_id, item in self.node_items.items():
            item.setSelected(False)
            item.is_related = node_id in {edge.source, edge.target}
            item.is_dimmed = not item.is_related
            item.update()
        for edge_key, item in self.edge_items.items():
            item.setSelected(edge_key == key)
            item.is_path = False
            item.is_related = edge_key == key
            item.is_dimmed = edge_key != key
            item.refresh_style()
            item.update()
        self.scene().blockSignals(False)
        self.edge_selected.emit(edge)

    def highlight_path(self, node_ids: tuple[str, ...], relations: tuple[str, ...]) -> None:
        path_nodes = set(node_ids)
        path_edges = {
            (node_ids[index], node_ids[index + 1], relations[index])
            for index in range(min(len(relations), len(node_ids) - 1))
        }
        for node_id, item in self.node_items.items():
            item.setSelected(False)
            item.is_related = node_id in path_nodes
            item.is_dimmed = node_id not in path_nodes
            item.update()
        for key, item in self.edge_items.items():
            item.setSelected(False)
            item.is_path = key in path_edges
            item.is_related = item.is_path
            item.is_dimmed = not item.is_path
            item.refresh_style()
            item.update()

    def clear_selection_state(self) -> None:
        self._selected_node_id = None
        self.scene().clearSelection()
        for item in self.node_items.values():
            item.is_related = item.is_dimmed = False
            item.update()
        for item in self.edge_items.values():
            item.is_related = item.is_dimmed = item.is_path = False
            item.refresh_style()
            item.update()

    def _scene_selection_changed(self) -> None:
        selected = self.scene().selectedItems()
        if len(selected) == 1 and isinstance(selected[0], GraphEdgeItem):
            self.select_edge(selected[0].edge.key)

    def fit_graph(self) -> None:
        if self.scene().items():
            self.fitInView(self.scene().itemsBoundingRect().adjusted(-30, -30, 30, 30), QtCore.Qt.AspectRatioMode.KeepAspectRatio)

    def reset_zoom(self) -> None:
        self.resetTransform()

    def zoom_by(self, factor: float) -> None:
        current = self.transform().m11()
        target = current * float(factor)
        if 0.15 <= target <= 5.0:
            self.scale(factor, factor)

    def center_node(self, node_id: str) -> None:
        item = self.node_items.get(node_id)
        if item:
            self.centerOn(item)

    def wheelEvent(self, event):
        self.zoom_by(1.18 if event.angleDelta().y() > 0 else 1 / 1.18)
        event.accept()

    def mousePressEvent(self, event):
        if event.button() == QtCore.Qt.MouseButton.MiddleButton:
            self._middle_pan = True
            self._last_pan = event.position().toPoint()
            self.setCursor(QtCore.Qt.CursorShape.ClosedHandCursor)
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        if self._middle_pan:
            current = event.position().toPoint()
            delta = current - self._last_pan
            self._last_pan = current
            self.horizontalScrollBar().setValue(self.horizontalScrollBar().value() - delta.x())
            self.verticalScrollBar().setValue(self.verticalScrollBar().value() - delta.y())
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == QtCore.Qt.MouseButton.MiddleButton:
            self._middle_pan = False
            self.unsetCursor()
            event.accept()
            return
        super().mouseReleaseEvent(event)