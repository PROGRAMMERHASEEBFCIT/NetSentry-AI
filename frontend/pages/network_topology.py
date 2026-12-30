"""Professional historical network topology dashboard."""

from PySide6.QtCore import Qt

from PySide6.QtWidgets import (
    QWidget,
    QFrame,
    QLabel,
    QPushButton,
    QComboBox,
    QLineEdit,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QSplitter,
    QScrollArea,
    QSizePolicy
)

from database.monitoring_repository import get_completed_runs
from database.alert_repository import (
    get_recent_alerts,
    get_alert_statistics
)
from topology.security_overlay import SecurityOverlayEngine

from topology.graph_builder import TopologyGraphBuilder
from topology.graph_layout import TopologyGraphLayout
from topology.endpoint_search import EndpointSearchEngine
from topology.graph_filter import TopologyGraphFilter

from frontend.widgets.topology_graph import TopologyGraphWidget
from frontend.widgets.communication_table import CommunicationTable
from PySide6.QtWidgets import QTabWidget


TOPOLOGY_STYLE = """
QFrame#topologyPanel {
    background-color: #111827;
    border: 1px solid #263449;
    border-radius: 12px;
}

QFrame#topologyCard {
    background-color: #111827;
    border: 1px solid #263449;
    border-radius: 10px;
}

QLabel {
    background-color: transparent;
}

QLabel#topologyHeading {
    color: #F1F5F9;
    font-size: 24px;
    font-weight: bold;
}

QLabel#topologySection {
    color: #67E8F9;
    font-size: 12px;
    font-weight: bold;
}

QLabel#topologyMuted {
    color: #94A3B8;
    font-size: 12px;
}

QLabel#topologyBadge {
    background-color: #164E63;
    color: #67E8F9;
    border: 1px solid #155E75;
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 11px;
    font-weight: bold;
}

QPushButton {
    background-color: #1E293B;
    color: #E2E8F0;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 8px 12px;
}

QPushButton:hover {
    background-color: #164E63;
    border-color: #22D3EE;
    color: #FFFFFF;
}

QPushButton:pressed {
    background-color: #155E75;
}

QPushButton:focus, QComboBox:focus {
    border: 1px solid #67E8F9;
}

QPushButton:disabled {
    color: #64748B;
    background-color: #111827;
}

QComboBox {
    background-color: #1E293B;
    color: #F1F5F9;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 8px;
}

QComboBox QAbstractItemView {
    background-color: #111827;
    color: #E2E8F0;
    selection-background-color: #164E63;
}

QSplitter::handle {
    background-color: #263449;
}

QScrollBar:vertical {
    background: #0B1120;
    width: 8px;
}

QScrollBar::handle:vertical {
    background: #334155;
    border-radius: 4px;
    min-height: 30px;
}
"""


def format_bytes(value):

    number = float(value)

    for unit in ("B", "KB", "MB", "GB", "TB", "PB", "EB"):

        if number < 1000 or unit == "EB":

            if unit == "B":
                return f"{number:,.0f} {unit}"

            return f"{number:,.2f} {unit}"

        number /= 1000


class TopologyMetricCard(QFrame):

    def __init__(self, title, color):

        super().__init__()

        self.setObjectName("topologyCard")

        self.setMinimumHeight(90)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)

        heading = QLabel(title)
        heading.setObjectName("topologyMuted")

        self.value = QLabel("--")

        self.value.setStyleSheet(
            f"color: {color};"
            "font-size: 24px;"
            "font-weight: bold;"
        )

        self.caption = QLabel("Awaiting session")
        self.caption.setObjectName("topologyMuted")
        self.caption.setWordWrap(True)

        layout.addWidget(heading)
        layout.addWidget(self.value)
        layout.addWidget(self.caption)

    def update_value(self, value, caption):

        self.value.setText(str(value))
        self.caption.setText(caption)


class NetworkTopologyPage(QWidget):

    def __init__(self, parent=None):

        super().__init__(parent)

        self._graph = None

        self._security_engine = SecurityOverlayEngine()
        self._security_alerts = []
        self._security_total = 0
        self._security_available = False
        self._security_overlay = {}

        self._builder = TopologyGraphBuilder()
        self._layout_engine = TopologyGraphLayout()

        self.setStyleSheet(TOPOLOGY_STYLE)

        self.build_interface()

    @staticmethod
    def muted_label(text):

        label = QLabel(text)
        label.setObjectName("topologyMuted")
        label.setWordWrap(True)

        return label

    @staticmethod
    def section_label(text):

        label = QLabel(text)
        label.setObjectName("topologySection")

        return label

    def build_interface(self):

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        outer.addWidget(scroll)

        content = QWidget()
        scroll.setWidget(content)

        layout = QVBoxLayout(content)

        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        # Dashboard heading

        header = QHBoxLayout()

        title = QLabel("Network Topology")
        title.setObjectName("topologyHeading")

        badge = QLabel("HISTORICAL ANALYSIS")
        badge.setObjectName("topologyBadge")

        header.addWidget(title)
        header.addStretch()
        header.addWidget(badge)

        layout.addLayout(header)

        layout.addWidget(self.muted_label(
            "Explore observed IP endpoints, directed communication "
            "and historical network traffic."
        ))

        # Session selection toolbar

        toolbar = QHBoxLayout()

        self.session_selector = QComboBox()

        self.session_selector.setMinimumWidth(180)

        self.session_selector.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed
        )

        self.session_selector.setAccessibleName(
            "Historical monitoring session"
        )

        self.session_selector.currentIndexChanged.connect(
            self.load_selected_session
        )

        self.refresh_button = QPushButton("Refresh sessions")

        self.refresh_button.clicked.connect(
            self.refresh_sessions
        )

        toolbar.addWidget(QLabel("Session"))
        toolbar.addWidget(self.session_selector, 1)
        toolbar.addWidget(self.refresh_button)

        layout.addLayout(toolbar)

        # Statistical overview

        cards = QGridLayout()
        cards.setSpacing(10)

        self.endpoint_card = TopologyMetricCard(
            "ENDPOINTS", "#38BDF8"
        )

        self.connection_card = TopologyMetricCard(
            "CONNECTIONS", "#A78BFA"
        )

        self.traffic_card = TopologyMetricCard(
            "MAPPED TRAFFIC", "#22D3EE"
        )

        self.coverage_card = TopologyMetricCard(
            "PACKET COVERAGE", "#F1F5F9"
        )

        cards.addWidget(self.endpoint_card, 0, 0)
        cards.addWidget(self.connection_card, 0, 1)
        cards.addWidget(self.traffic_card, 0, 2)
        cards.addWidget(self.coverage_card, 0, 3)

        for column in range(4):
            cards.setColumnStretch(column, 1)

        layout.addLayout(cards)

        # Resizable investigation workspace

        splitter = QSplitter(Qt.Orientation.Horizontal)

        splitter.setChildrenCollapsible(False)

        splitter.addWidget(self.build_graph_panel())
        splitter.addWidget(self.build_inspector_panel())

        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)

        splitter.setSizes([760, 300])

        self.investigation_tabs = QTabWidget()

        self.investigation_tabs.setAccessibleName(
            "Network investigation workspace"
        )

        self.investigation_tabs.setDocumentMode(True)

        self.investigation_tabs.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #263449;
                background-color: #0B1120;
                border-radius: 6px;
            }

            QTabBar::tab {
                background-color: #111827;
                color: #94A3B8;
                padding: 12px 20px;
                border: 1px solid #263449;
                font-weight: bold;
            }

            QTabBar::tab:selected {
                background-color: #164E63;
                color: #67E8F9;
                border-bottom: 2px solid #22D3EE;
            }

            QTabBar::tab:hover {
                color: #E2E8F0;
                background-color: #1E293B;
            }
        """)

        self.investigation_tabs.addTab(
            splitter,
            "Network Map"
        )

        layout.addWidget(self.investigation_tabs, 1)

        self.communication_table = CommunicationTable()

        self.communication_table.endpoint_requested.connect(
            self.graph_widget.select_endpoint
        )

        self.investigation_tabs.addTab(
            self.communication_table,
            "Communication Intelligence"
        )

        self.communication_table.endpoint_requested.connect(
            lambda _: self.investigation_tabs.setCurrentIndex(0)
        )

        self.security_summary = self.muted_label(
            "Security evidence: no session loaded."
        )

        self.security_summary.setWordWrap(True)

        self.security_summary.setStyleSheet("""
            QLabel {
                background-color: #111827;
                color: #CBD5E1;
                border: 1px solid #263449;
                border-left: 3px solid #22D3EE;
                border-radius: 5px;
                padding: 10px;
                font-size: 12px;
            }
        """)

        layout.insertWidget(
            layout.indexOf(self.investigation_tabs),
            self.security_summary
        )

        # Coverage and privacy information

        self.coverage_label = self.muted_label(
            "Select a monitoring session."
        )

        layout.addWidget(self.coverage_label)

        self.status_label = self.muted_label(
            "Ready to load historical topology."
        )

        layout.addWidget(self.status_label)

        layout.addWidget(self.muted_label(
            "Passive observation only. IP endpoints are not "
            "necessarily physical devices. Address categories "
            "do not indicate whether an endpoint is malicious."
        ))

    def build_graph_panel(self):

        panel = QFrame()
        panel.setObjectName("topologyPanel")

        layout = QVBoxLayout(panel)
        layout.setContentsMargins(12, 12, 12, 12)

        layout.addWidget(self.section_label(
            "NETWORK COMMUNICATION MAP"
        ))

        self._original_graph = None
        self._original_positions = {}
        self._filter_engine = TopologyGraphFilter()

        filter_row = QHBoxLayout()

        self.ip_version_filter = QComboBox()
        self.ip_version_filter.setAccessibleName(
            "Filter by IP version"
        )

        self.ip_version_filter.addItem("All versions", None)
        self.ip_version_filter.addItem("IPv4", 4)
        self.ip_version_filter.addItem("IPv6", 6)

        self.scope_filter = QComboBox()
        self.scope_filter.setAccessibleName(
            "Filter by address scope"
        )

        self.scope_filter.addItem("All scopes", None)

        for scope in TopologyGraphWidget.SCOPE_COLORS:

            self.scope_filter.addItem(
                scope.replace("_", " ").title(),
                scope
            )

        self.reset_filters_button = QPushButton("Reset filters")

        filter_row.addWidget(QLabel("IP version"))
        filter_row.addWidget(self.ip_version_filter, 1)
        filter_row.addWidget(QLabel("Address scope"))
        filter_row.addWidget(self.scope_filter, 1)
        filter_row.addWidget(self.reset_filters_button)

        layout.addLayout(filter_row)

        self.filter_status = self.muted_label(
            "Showing all loaded endpoints."
        )

        self.filter_status.setWordWrap(True)

        layout.addWidget(self.filter_status)

        self.ip_version_filter.currentIndexChanged.connect(
            self.apply_graph_filters
        )

        self.scope_filter.currentIndexChanged.connect(
            self.apply_graph_filters
        )

        self.reset_filters_button.clicked.connect(
            self.reset_graph_filters
        )

        self._search_engine = EndpointSearchEngine()

        search_row = QHBoxLayout()

        self.endpoint_search = QLineEdit()
        self.endpoint_search.setPlaceholderText(
            "Search IPv4 or IPv6 address..."
        )
        self.endpoint_search.setAccessibleName(
            "Search displayed endpoints"
        )
        self.endpoint_search.setMaxLength(64)
        self.endpoint_search.setClearButtonEnabled(True)

        self.endpoint_search.setStyleSheet("""
            QLineEdit {
                background-color: #0B1120;
                color: #E2E8F0;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 8px;
            }

            QLineEdit:focus {
                border: 1px solid #22D3EE;
            }
        """)

        self.search_results = QComboBox()
        self.search_results.setAccessibleName(
            "Matching network endpoints"
        )
        self.search_results.setMinimumWidth(140)
        self.search_results.setEnabled(False)

        self.locate_button = QPushButton("Locate")
        self.locate_button.setEnabled(False)

        search_row.addWidget(self.endpoint_search, 2)
        search_row.addWidget(self.search_results, 2)
        search_row.addWidget(self.locate_button)

        layout.addLayout(search_row)

        self.search_status = self.muted_label(
            "Search endpoints displayed in this graph."
        )

        layout.addWidget(self.search_status)

        self.endpoint_search.textChanged.connect(
            self.update_search_results
        )

        self.endpoint_search.returnPressed.connect(
            self.locate_search_result
        )

        self.locate_button.clicked.connect(
            self.locate_search_result
        )

        self.search_results.activated.connect(
            self.locate_search_result
        )

        controls = QHBoxLayout()

        zoom_in = QPushButton("+")
        zoom_out = QPushButton("-")
        fit = QPushButton("Fit view")

        clear = QPushButton("Clear selection")

        clear.setToolTip(
            "Restore visibility of all endpoints and connections"
        )

        clear.clicked.connect(self.clear_graph_selection)

        zoom_in.setToolTip("Zoom in")
        zoom_out.setToolTip("Zoom out")
        fit.setToolTip("Restore the complete graph view")

        zoom_in.setAccessibleName("Zoom in")
        zoom_out.setAccessibleName("Zoom out")

        controls.addStretch()
        controls.addWidget(zoom_in)
        controls.addWidget(zoom_out)
        controls.addWidget(fit)
        controls.addWidget(clear)

        layout.addLayout(controls)

        self.graph_widget = TopologyGraphWidget()

        self.graph_widget.plot.setMinimumHeight(380)

        self.graph_widget.endpoint_selected.connect(
            self.show_endpoint
        )

        zoom_in.clicked.connect(
            lambda: self.zoom_graph(0.8)
        )

        zoom_out.clicked.connect(
            lambda: self.zoom_graph(1.25)
        )

        fit.clicked.connect(
            self.graph_widget.reset_view
        )

        layout.addWidget(self.graph_widget, 1)

        legend = QGridLayout()

        for index, (scope, color) in enumerate(
            TopologyGraphWidget.SCOPE_COLORS.items()
        ):

            item = QLabel(
                f"\u25cf {scope.replace('_', ' ').title()}"
            )

            item.setStyleSheet(
                f"color: {color}; font-size: 11px;"
            )

            legend.addWidget(
                item, index // 3, index % 3
            )

        layout.addLayout(legend)

        layout.addWidget(self.muted_label(
            "Security outlines: Blue = Informational | "
            "Yellow = Low | Orange = Medium | "
            "Red = High | Magenta = Critical"
        ))

        layout.addWidget(self.muted_label(
            "Node size: endpoint traffic | "
            "Line width: connection traffic"
        ))

        return panel

    def build_inspector_panel(self):

        panel = QFrame()
        panel.setObjectName("topologyPanel")

        panel.setMinimumWidth(240)

        layout = QVBoxLayout(panel)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(12)

        layout.addWidget(self.section_label(
            "ENDPOINT INTELLIGENCE"
        ))

        self.endpoint_address = QLabel(
            "No endpoint selected"
        )

        self.endpoint_address.setTextFormat(
            Qt.TextFormat.PlainText
        )

        self.endpoint_address.setWordWrap(True)

        self.endpoint_address.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )

        self.endpoint_address.setStyleSheet(
            "color: #67E8F9;"
            "font-size: 16px;"
            "font-weight: bold;"
        )

        layout.addWidget(self.endpoint_address)

        self.endpoint_category = self.muted_label(
            "Select a node on the graph."
        )

        layout.addWidget(self.endpoint_category)

        layout.addWidget(self.section_label(
            "TRAFFIC ANALYSIS"
        ))

        self.endpoint_fields = {}

        for key, title in (
            ("sent_packets", "Sent packets"),
            ("received_packets", "Received packets"),
            ("sent_bytes", "Sent traffic"),
            ("received_bytes", "Received traffic"),
            ("incoming", "Displayed incoming links"),
            ("outgoing", "Displayed outgoing links")
        ):

            row = QVBoxLayout()
            row.setSpacing(3)

            row.addWidget(self.muted_label(title))

            value = QLabel("--")

            value.setStyleSheet(
                "color: #F1F5F9;"
                "font-size: 17px;"
                "font-weight: bold;"
            )

            row.addWidget(value)

            self.endpoint_fields[key] = value

            layout.addLayout(row)

        layout.addWidget(self.section_label(
            "SECURITY EVIDENCE"
        ))

        self.endpoint_security = self.muted_label(
            "Select an endpoint to inspect associated alerts."
        )

        self.endpoint_security.setTextFormat(
            Qt.TextFormat.PlainText
        )

        layout.addWidget(self.endpoint_security)

        layout.addStretch()

        layout.addWidget(self.muted_label(
            "Traffic counters describe the full selected "
            "session. Link counts describe the displayed graph."
        ))

        return panel

    def zoom_graph(self, factor):

        if self._graph is None:
            return

        self.graph_widget.plot.getViewBox().scaleBy(
            (factor, factor)
        )

    def clear_graph_selection(self):

        self.graph_widget.clear_selection()

        self.clear_inspector()

    def clear_inspector(self):

        self.endpoint_security.setText(
            "Select an endpoint to inspect associated alerts."
        )

        if hasattr(self, "communication_table"):

            self.communication_table.set_graph(
                self._graph
            )

        self.endpoint_address.setText(
            "No endpoint selected"
        )

        self.endpoint_category.setText(
            "Select a node on the graph."
        )

        for field in self.endpoint_fields.values():
            field.setText("--")

    def clear_dashboard(self):

        self._security_alerts = []
        self._security_total = 0
        self._security_available = False
        self._security_overlay = {}

        self.security_summary.setText(
            "Security evidence: no session loaded."
        )

        if hasattr(self, "communication_table"):
            self.communication_table.clear()

        self._original_graph = None
        self._original_positions = {}

        self.reset_graph_filters()

        self.reset_endpoint_search()

        self._graph = None

        self.graph_widget.clear_graph()

        self.clear_inspector()

        for card in (
            self.endpoint_card,
            self.connection_card,
            self.traffic_card,
            self.coverage_card
        ):

            card.update_value("--", "No session loaded")

        self.coverage_label.setText(
            "No topology coverage available."
        )

    def refresh_sessions(self):

        previous = self.session_selector.currentData()

        self.session_selector.blockSignals(True)

        try:

            runs = get_completed_runs(limit=100)

            self.session_selector.clear()

            for run in runs:

                label = (
                    f"#{run['run_id']} | "
                    f"{run['interface']} | "
                    f"{run['status'].title()} | "
                    f"{run['started_at'][:10]}"
                )

                self.session_selector.addItem(
                    label, run["run_id"]
                )

            index = self.session_selector.findData(previous)

            if index < 0 and runs:
                index = 0

            self.session_selector.setCurrentIndex(index)

        except Exception:

            self.session_selector.clear()
            self.clear_dashboard()

            self.status_label.setText(
                "Unable to retrieve sessions. "
                "Check the database and retry."
            )

            return

        finally:

            self.session_selector.blockSignals(False)

        self.load_selected_session()

    def load_selected_session(self, index=None):

        run_id = self.session_selector.currentData()

        self.clear_dashboard()

        if run_id is None:

            self.status_label.setText(
                "No finalized monitoring sessions available. "
                "Complete a live monitoring session first."
            )

            return

        try:

            graph = self._builder.build(run_id)

            positions = self._layout_engine.calculate(graph)

            self.graph_widget.set_graph(graph, positions)

        except Exception:

            self.clear_dashboard()

            self.status_label.setText(
                "Unable to load this topology. "
                "Refresh sessions and try again."
            )

            return

        self._graph = graph
        self._original_graph = graph
        self._original_positions = dict(positions)

        self.load_security_evidence(run_id)

        self.communication_table.set_graph(graph)

        data = graph.graph

        self.endpoint_card.update_value(
            f"{data['total_endpoints']:,}",
            f"{data['displayed_endpoints']:,} displayed"
        )

        self.connection_card.update_value(
            f"{data['total_connections']:,}",
            f"{data['displayed_connections']:,} displayed"
        )

        self.traffic_card.update_value(
            format_bytes(data["mapped_bytes"]),
            f"{data['mapped_packets']:,} mapped packets"
        )

        self.coverage_card.update_value(
            f"{data['overall_packet_coverage_percent']:.2f}%",
            "Captured packets mapped"
        )

        self.coverage_label.setText(
            f"Window coverage: "
            f"{data['window_coverage_percent']:.2f}% | "
            f"Displayed mapped packets: "
            f"{data['displayed_packet_percent']:.2f}%"
        )

        if data["truncated"]:

            self.status_label.setText(
                f"Bounded view: "
                f"{data['omitted_endpoints']:,} endpoints and "
                f"{data['omitted_connections']:,} connections "
                "omitted by visualization limits."
            )

        elif graph.number_of_nodes() == 0:

            self.status_label.setText(
                "This session has no observed IP topology. "
                "Older sessions may predate topology collection."
            )

        else:

            self.status_label.setText(
                f"Session #{run_id} loaded successfully. "
                "Select an endpoint to investigate."
            )

    def reset_graph_filters(self, *_):

        for control in (
            self.ip_version_filter,
            self.scope_filter
        ):

            previous = control.blockSignals(True)

            try:
                control.setCurrentIndex(0)
            finally:
                control.blockSignals(previous)

        self.filter_status.setText(
            "Showing all loaded endpoints."
        )

        if self._original_graph is not None:
            self.apply_graph_filters()

    def apply_graph_filters(self, *_):

        if self._original_graph is None:
            return False

        version = self.ip_version_filter.currentData()
        scope = self.scope_filter.currentData()

        previous_graph = self._graph

        try:

            graph = self._filter_engine.apply(
                self._original_graph,
                ip_version=version,
                address_scope=scope
            )

            positions = {
                address: self._original_positions[address]
                for address in graph.nodes
            }

            self.graph_widget.set_graph(
                graph,
                positions
            )

        except Exception:

            if previous_graph is not None:

                previous_positions = {
                    address: self._original_positions[address]
                    for address in previous_graph.nodes
                }

                self.graph_widget.set_graph(
                    previous_graph,
                    previous_positions
                )

                for control, key in (
                    (self.ip_version_filter, "filter_ip_version"),
                    (self.scope_filter, "filter_address_scope")
                ):

                    previous = control.blockSignals(True)

                    try:
                        control.setCurrentIndex(
                            control.findData(
                                previous_graph.graph.get(key)
                            )
                        )
                    finally:
                        control.blockSignals(previous)

            self.refresh_security_overlay()

            self.clear_inspector()

            self.filter_status.setText(
                "Unable to apply filters. Reload the session."
            )

            return False

        self._graph = graph

        self.refresh_security_overlay()

        self.clear_inspector()

        self.update_search_results(
            self.endpoint_search.text()
        )

        data = graph.graph

        self.endpoint_card.update_value(
            f"{data['total_endpoints']:,}",
            f"{data['displayed_endpoints']:,} displayed"
        )

        self.connection_card.update_value(
            f"{data['total_connections']:,}",
            f"{data['displayed_connections']:,} displayed"
        )

        self.coverage_label.setText(
            f"Window coverage: "
            f"{data['window_coverage_percent']:.2f}% | "
            f"Displayed mapped packets: "
            f"{data['displayed_packet_percent']:.2f}%"
        )

        if not data["filter_active"]:

            self.filter_status.setText(
                "Showing all loaded endpoints."
            )

        elif graph.number_of_nodes() == 0:

            self.filter_status.setText(
                "No loaded endpoints match these filters."
            )

        else:

            self.filter_status.setText(
                f"Showing {graph.number_of_nodes():,} endpoints | "
                f"{graph.number_of_edges():,} connections | "
                f"{format_bytes(data['displayed_bytes'])} "
                "visible connection traffic"
            )

        return True

    def load_security_evidence(self, run_id):

        try:

            self._security_alerts = get_recent_alerts(
                run_id,
                limit=10000
            )

            self._security_total = get_alert_statistics(
                run_id
            )["total"]

            self._security_available = True

        except Exception:

            self._security_alerts = []
            self._security_total = 0
            self._security_available = False

        self.refresh_security_overlay()

    def refresh_security_overlay(self):

        self._security_overlay = {}

        if self._graph is None:
            return

        if not self._security_available:

            self.graph_widget.set_security_overlay({})

            self.security_summary.setText(
                "Security evidence unavailable. "
                "Refresh the session to retry."
            )

            return

        result = self._security_engine.build(
            self._graph,
            self._security_alerts,
            self._graph.graph["run_id"]
        )

        self._security_overlay = result["endpoints"]

        self.graph_widget.set_security_overlay(
            self._security_overlay
        )

        text = (
            f"Security evidence | "
            f"{self._security_total:,} recorded alerts | "
            f"{result['associated_endpoints']:,} "
            "associated displayed endpoints | "
            f"{result['unattributed_alerts']:,} "
            "unattributed alerts | "
            f"{result['outside_graph_alerts']:,} "
            "alerts outside displayed graph"
        )

        if self._security_total > len(self._security_alerts):

            text += (
                " | Partial evidence: latest "
                f"{len(self._security_alerts):,} alerts loaded"
            )

        if result["ignored_alerts"]:

            text += (
                f" | {result['ignored_alerts']:,} "
                "unsupported alert records"
            )

        self.security_summary.setText(text)

    def show_endpoint_security(self, address):

        if not self._security_available:

            self.endpoint_security.setText(
                "Security evidence unavailable."
            )

            return

        record = self._security_overlay.get(address)

        if record is None:

            self.endpoint_security.setText(
                "No associated alerts in loaded evidence. "
                "This does not establish endpoint safety."
            )

            return

        lines = [
            f"Associated alerts: {record['alert_count']:,}",
            f"Highest severity: "
            f"{record['highest_severity'].title()}",
            ""
        ]

        for alert in record["alerts"][:5]:

            lines.append(
                f"{alert['severity'].title()} | "
                f"{alert['title']}"
            )

        if record["alert_count"] > 5:

            lines.append(
                f"+ {record['alert_count'] - 5:,} more alerts"
            )

        self.endpoint_security.setText("\\n".join(lines))

    def update_search_results(self, query):

        self.search_results.clear()
        self.search_results.setEnabled(False)
        self.locate_button.setEnabled(False)

        if not query.strip():

            self.search_status.setText(
                "Search endpoints displayed in this graph."
            )

            return

        if self._graph is None:

            self.search_status.setText(
                "No network graph loaded."
            )

            return

        matches = self._search_engine.search(
            self._graph,
            query
        )

        if not matches:

            self.search_status.setText(
                "No matching displayed endpoints."
            )

            return

        for address in matches:

            self.search_results.addItem(
                address,
                address
            )

        self.search_results.setEnabled(True)
        self.locate_button.setEnabled(True)

        self.search_status.setText(
            f"{len(matches)} matching endpoint(s)."
        )

    def locate_search_result(self, *_):

        address = self.search_results.currentData()

        if not address:
            return False

        if self._graph is None or address not in self._graph:
            return False

        selected = self.graph_widget.select_endpoint(address)

        if selected:

            self.search_status.setText(
                f"Selected endpoint: {address}"
            )

        return selected

    def reset_endpoint_search(self):

        self.endpoint_search.clear()
        self.update_search_results("")

    def show_endpoint(self, address):

        if (
            self._graph is not None
            and address in self._graph
        ):

            self.communication_table.set_graph(
                self._graph,
                endpoint=address
            )

        if self._graph is None or address not in self._graph:
            return

        self.show_endpoint_security(address)

        data = self._graph.nodes[address]

        self.endpoint_address.setText(address)

        self.endpoint_category.setText(
            f"IPv{data['ip_version']} | "
            f"{data['address_scope'].replace('_', ' ').title()}"
        )

        self.endpoint_fields["sent_packets"].setText(
            f"{data['sent_packets']:,}"
        )

        self.endpoint_fields["received_packets"].setText(
            f"{data['received_packets']:,}"
        )

        self.endpoint_fields["sent_bytes"].setText(
            format_bytes(data["sent_bytes"])
        )

        self.endpoint_fields["received_bytes"].setText(
            format_bytes(data["received_bytes"])
        )

        self.endpoint_fields["incoming"].setText(
            str(self._graph.in_degree(address))
        )

        self.endpoint_fields["outgoing"].setText(
            str(self._graph.out_degree(address))
        )
