"""Interactive visualization of observed network relationships."""

import math

import networkx as nx
import pyqtgraph as pg

from PySide6.QtCore import Signal, QPointF
from PySide6.QtGui import QColor, QPainterPath
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QLabel,
    QGraphicsPathItem
)

from topology.topology_limits import DEFAULT_TOPOLOGY_LIMITS


class TopologyGraphWidget(QWidget):

    endpoint_selected = Signal(str)

    SECURITY_COLORS = {
        "informational": "#60A5FA",
        "low": "#FACC15",
        "medium": "#FB923C",
        "high": "#EF4444",
        "critical": "#E879F9"
    }

    SCOPE_COLORS = {
        "private": "#22C55E",
        "global": "#38BDF8",
        "multicast": "#A855F7",
        "loopback": "#EAB308",
        "link_local": "#F97316",
        "reserved": "#F87171",
        "unspecified": "#64748B",
        "other": "#94A3B8"
    }

    def __init__(self, parent=None):

        super().__init__(parent)

        self._graph = None
        self._positions = {}
        self._edge_items = []
        self._security_endpoints = {}
        self._selected = None

        layout = QVBoxLayout(self)

        self.plot = pg.PlotWidget(
            background="#0B1120"
        )

        self.plot.setMinimumHeight(450)

        self.plot.hideAxis("left")
        self.plot.hideAxis("bottom")

        self.plot.showGrid(
            x=True,
            y=True,
            alpha=0.08
        )

        self.plot.setAspectLocked(True)

        self.plot.setMenuEnabled(False)

        self.plot.getViewBox().setMouseMode(
            pg.ViewBox.PanMode
        )

        from topology.endpoint_tooltip import EndpointTooltipBuilder

        self._tooltip_builder = EndpointTooltipBuilder()

        self.scatter = pg.ScatterPlotItem(
            pxMode=True,
            hoverable=True,
            tip=self._build_hover_tooltip,
            hoverPen=pg.mkPen("#FFFFFF", width=2)
        )

        self.plot.setStyleSheet("""
            QToolTip {
                background-color: #111827;
                color: #E2E8F0;
                border: 1px solid #0891B2;
                border-radius: 6px;
                padding: 10px;
                font-size: 12px;
            }
        """)

        self.scatter.setZValue(10)

        self.scatter.sigClicked.connect(
            self._on_node_clicked
        )

        self.plot.addItem(self.scatter)

        layout.addWidget(self.plot, 1)

        self.status_label = QLabel(
            "No network topology loaded."
        )

        self.status_label.setWordWrap(True)

        layout.addWidget(self.status_label)

    @staticmethod
    def _scaled_size(value, maximum, minimum, upper):

        if maximum <= 0:
            return minimum

        ratio = (
            math.log1p(value)
            / math.log1p(maximum)
        )

        return minimum + ratio * (upper - minimum)

    def clear_graph(self):

        for item in self._edge_items:
            self.plot.removeItem(item)

        self._edge_items.clear()

        self.scatter.clear()
        self._security_endpoints = {}

        self._graph = None
        self._positions = {}
        self._selected = None

        self.status_label.setText(
            "No network topology loaded."
        )

    def set_graph(self, graph, positions):

        if (
            not isinstance(graph, nx.DiGraph)
            or graph.is_multigraph()
        ):
            raise TypeError("Invalid directed graph.")

        DEFAULT_TOPOLOGY_LIMITS.check_visual_endpoints(
            graph.number_of_nodes()
        )

        DEFAULT_TOPOLOGY_LIMITS.check_visual_connections(
            graph.number_of_edges()
        )

        if set(positions) != set(graph.nodes):
            raise ValueError("Incomplete graph positions.")

        for x, y in positions.values():

            if not math.isfinite(x) or not math.isfinite(y):
                raise ValueError("Invalid graph coordinates.")

        self.clear_graph()

        self._graph = graph
        self._positions = dict(positions)

        if graph.number_of_nodes() == 0:

            self.status_label.setText(
                "No observed IP endpoints in this session."
            )

            return

        self._draw_connections()
        self._draw_endpoints()

        self.status_label.setText(
            f"{graph.number_of_nodes()} displayed endpoints | "
            f"{graph.number_of_edges()} directed relationships | "
            "Scroll to zoom, drag to pan, click to inspect."
        )

        self.reset_view()

    def _draw_connections(self):

        maximum = max(
            (
                data["byte_count"]
                for _, _, data in self._graph.edges(data=True)
            ),
            default=0
        )

        related = set()

        if self._selected is not None:

            related.add(self._selected)

            related.update(
                self._graph.predecessors(self._selected)
            )

            related.update(
                self._graph.successors(self._selected)
            )

        for source, destination, data in (
            self._graph.edges(data=True)
        ):

            width = self._scaled_size(
                data["byte_count"],
                maximum,
                0.7,
                3.5
            )

            path = self._connection_path(
                source,
                destination
            )

            item = QGraphicsPathItem(path)

            selected_connection = (
                self._selected is not None
                and self._selected in (source, destination)
            )

            if selected_connection:

                color = QColor("#22D3EE")
                color.setAlpha(240)

                width = max(width, 2.0)

            elif self._selected is not None:

                color = QColor("#64748B")
                color.setAlpha(45)

            else:

                color = QColor("#64748B")
                color.setAlpha(185)

            pen = pg.mkPen(color, width=width)

            pen.setCosmetic(True)

            item.setPen(pen)
            item.setZValue(1)

            self.plot.addItem(item)

            self._edge_items.append(item)

    def _connection_path(self, source, destination):

        x1, y1 = self._positions[source]
        x2, y2 = self._positions[destination]

        path = QPainterPath()

        if source == destination:

            radius = 0.07

            path.addEllipse(
                QPointF(x1 + radius, y1 + radius),
                radius,
                radius
            )

            return path

        dx = x2 - x1
        dy = y2 - y1

        distance = math.hypot(dx, dy)

        if distance < 1e-12:
            return path

        reciprocal = self._graph.has_edge(
            destination,
            source
        )

        offset = 0.12 * distance if reciprocal else 0.0

        cx = (x1 + x2) / 2 - dy / distance * offset
        cy = (y1 + y2) / 2 + dx / distance * offset

        path.moveTo(x1, y1)

        path.quadTo(cx, cy, x2, y2)

        # Direction marker positioned along the connection.
        t = 0.72

        ax = (
            (1 - t) ** 2 * x1
            + 2 * (1 - t) * t * cx
            + t ** 2 * x2
        )

        ay = (
            (1 - t) ** 2 * y1
            + 2 * (1 - t) * t * cy
            + t ** 2 * y2
        )

        tx = (
            2 * (1 - t) * (cx - x1)
            + 2 * t * (x2 - cx)
        )

        ty = (
            2 * (1 - t) * (cy - y1)
            + 2 * t * (y2 - cy)
        )

        angle = math.atan2(ty, tx)

        arrow_size = min(0.035, distance * 0.18)

        for delta in (-0.5, 0.5):

            path.moveTo(ax, ay)

            path.lineTo(
                ax - arrow_size * math.cos(angle + delta),
                ay - arrow_size * math.sin(angle + delta)
            )

        return path

    def set_security_overlay(self, overlay):

        self._security_endpoints = {}

        if self._graph is None:
            return

        self._security_endpoints = {
            address: record
            for address, record in overlay.items()
            if address in self._graph
        }

        self._draw_endpoints()

    def _endpoint_pen(self, address, selected):

        if selected:
            return pg.mkPen("#67E8F9", width=3)

        record = self._security_endpoints.get(address)

        if record:

            color = self.SECURITY_COLORS.get(
                record["highest_severity"]
            )

            if color:
                return pg.mkPen(color, width=3)

        return pg.mkPen("#1E293B", width=1)

    def _draw_endpoints(self):

        maximum = max(
            (
                data["total_bytes"]
                for _, data in self._graph.nodes(data=True)
            ),
            default=0
        )

        spots = []

        related = set()

        if self._selected is not None:

            related.add(self._selected)

            related.update(
                self._graph.predecessors(self._selected)
            )

            related.update(
                self._graph.successors(self._selected)
            )

        for address, data in self._graph.nodes(data=True):

            color = self.SCOPE_COLORS.get(
                data["address_scope"],
                self.SCOPE_COLORS["other"]
            )

            size = self._scaled_size(
                data["total_bytes"],
                maximum,
                9,
                24
            )

            selected = address == self._selected

            brush_color = QColor(color)

            if (
                self._selected is not None
                and address not in related
            ):
                brush_color.setAlpha(65)

            spots.append({
                "pos": self._positions[address],
                "data": address,
                "size": size,
                "brush": pg.mkBrush(brush_color),
                "pen": self._endpoint_pen(
                    address, selected
                )
            })

        self.scatter.setData(spots)

    def _build_hover_tooltip(self, x, y, data):

        """Return intelligence for the currently hovered endpoint."""

        if self._graph is None:
            return ""

        if not isinstance(data, str):
            return ""

        if data not in self._graph:
            return ""

        try:

            tooltip = self._tooltip_builder.build(
                self._graph,
                data
            )

            record = self._security_endpoints.get(data)

            if record:

                tooltip += (
                    "\n\nSECURITY EVIDENCE"
                    f"\nAssociated alerts: {record['alert_count']}"
                    f"\nHighest severity: "
                    f"{record['highest_severity'].title()}"
                )

            return tooltip

        except (KeyError, TypeError, ValueError):

            return f"Endpoint: {data}"

    def _on_node_clicked(self, scatter, points, event):

        if len(points) == 0:
            return

        self.select_endpoint(points[0].data())

    def select_endpoint(self, address):

        if self._graph is None:
            return False

        if address not in self._graph:
            return False

        self._selected = address

        for item in self._edge_items:
            self.plot.removeItem(item)

        self._edge_items.clear()

        self._draw_connections()
        self._draw_endpoints()

        self.endpoint_selected.emit(address)

        return True

    def clear_selection(self):

        if self._graph is None:
            return

        self._selected = None

        for item in self._edge_items:
            self.plot.removeItem(item)

        self._edge_items.clear()

        self._draw_connections()
        self._draw_endpoints()

    def reset_view(self):
        """Fit the viewport using actual endpoint coordinates."""

        if not self._positions:

            self.plot.setRange(
                xRange=(-1, 1),
                yRange=(-1, 1),
                padding=0,
                disableAutoRange=True
            )

            return

        xs = [position[0] for position in self._positions.values()]
        ys = [position[1] for position in self._positions.values()]

        min_x, max_x = min(xs), max(xs)
        min_y, max_y = min(ys), max(ys)

        center_x = (min_x + max_x) / 2
        center_y = (min_y + max_y) / 2

        span_x = max(max_x - min_x, 0.5)
        span_y = max(max_y - min_y, 0.5)

        margin = 1.25

        half_width = span_x * margin / 2
        half_height = span_y * margin / 2

        self.plot.setRange(
            xRange=(
                center_x - half_width,
                center_x + half_width
            ),
            yRange=(
                center_y - half_height,
                center_y + half_height
            ),
            padding=0,
            disableAutoRange=True
        )

    def statistics(self):

        return {
            "nodes": (
                self._graph.number_of_nodes()
                if self._graph is not None else 0
            ),
            "edges": len(self._edge_items),
            "selected_endpoint": self._selected
        }
