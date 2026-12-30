"""Interactive table for observed network relationships."""

from PySide6.QtCore import Qt, Signal

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QVBoxLayout,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QAbstractItemView
)

from topology.communication_intelligence import (
    CommunicationIntelligence
)

from topology.endpoint_tooltip import format_traffic


class NumericTableItem(QTableWidgetItem):
    """Display formatted values while preserving numeric sorting."""

    def __init__(self, text, value):

        super().__init__(text)

        self.setData(Qt.ItemDataRole.UserRole, value)

        self.setTextAlignment(
            Qt.AlignmentFlag.AlignRight
            | Qt.AlignmentFlag.AlignVCenter
        )

    def __lt__(self, other):

        left = self.data(Qt.ItemDataRole.UserRole)
        right = other.data(Qt.ItemDataRole.UserRole)

        if left is not None and right is not None:
            return left < right

        return super().__lt__(other)


class CommunicationTable(QWidget):

    endpoint_requested = Signal(str)

    HEADERS = (
        "Source",
        "Destination",
        "Packets",
        "Traffic",
        "Protocol",
        "Direction"
    )

    def __init__(self, parent=None):

        super().__init__(parent)

        self._engine = CommunicationIntelligence()

        layout = QVBoxLayout(self)

        layout.setContentsMargins(0, 0, 0, 0)

        heading = QLabel("COMMUNICATION INTELLIGENCE")

        heading.setStyleSheet(
            "color: #67E8F9;"
            "font-size: 12px;"
            "font-weight: bold;"
        )

        layout.addWidget(heading)

        self.summary = QLabel(
            "No communication relationships loaded."
        )

        self.summary.setWordWrap(True)

        self.summary.setStyleSheet(
            "color: #94A3B8; font-size: 12px;"
        )

        layout.addWidget(self.summary)

        self.table = QTableWidget(0, len(self.HEADERS))

        self.table.setHorizontalHeaderLabels(self.HEADERS)

        self.table.setAccessibleName(
            "Observed network communication relationships"
        )

        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )

        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )

        self.table.setAlternatingRowColors(True)

        self.table.verticalHeader().setVisible(False)

        self.table.setMinimumHeight(260)

        header = self.table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )

        header.setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )

        header.setSectionResizeMode(
            1, QHeaderView.ResizeMode.Stretch
        )

        self.table.setStyleSheet("""
            QTableWidget {
                background-color: #0B1120;
                alternate-background-color: #111827;
                color: #E2E8F0;
                border: 1px solid #263449;
                border-radius: 6px;
                gridline-color: #263449;
                selection-background-color: #164E63;
                selection-color: #F1F5F9;
            }

            QHeaderView::section {
                background-color: #1E293B;
                color: #CBD5E1;
                padding: 8px;
                border: none;
                font-weight: bold;
            }

            QTableWidget::item {
                padding: 5px;
            }
        """)

        self.table.setSortingEnabled(True)

        self.table.cellDoubleClicked.connect(
            self._request_endpoint
        )

        layout.addWidget(self.table)

        instruction = QLabel(
            "Double-click a source or destination "
            "address to investigate that endpoint."
        )

        instruction.setWordWrap(True)

        instruction.setStyleSheet(
            "color: #94A3B8; font-size: 11px;"
        )

        layout.addWidget(instruction)

    def clear(self):

        self.table.clearContents()
        self.table.setRowCount(0)

        self.summary.setText(
            "No communication relationships loaded."
        )

    def set_graph(self, graph, endpoint=None):

        if graph is None:

            self.clear()
            return

        records = self._engine.build(
            graph,
            endpoint
        )

        self.table.setSortingEnabled(False)

        try:

            self.table.clearContents()
            self.table.setRowCount(len(records))

            for row, record in enumerate(records):

                values = (
                    QTableWidgetItem(record["source"]),

                    QTableWidgetItem(record["destination"]),

                    NumericTableItem(
                        f"{record['packet_count']:,}",
                        record["packet_count"]
                    ),

                    NumericTableItem(
                        format_traffic(record["byte_count"]),
                        record["byte_count"]
                    ),

                    QTableWidgetItem(
                        record["dominant_protocol"]
                    ),

                    QTableWidgetItem(
                        record["direction"]
                    )
                )

                for column, item in enumerate(values):

                    item.setToolTip(item.text())

                    self.table.setItem(
                        row, column, item
                    )

        finally:

            self.table.setSortingEnabled(True)

        self.table.sortItems(
            3, Qt.SortOrder.DescendingOrder
        )

        packets = sum(
            record["packet_count"]
            for record in records
        )

        traffic = sum(
            record["byte_count"]
            for record in records
        )

        scope = (
            f"Selected endpoint: {endpoint}"
            if endpoint is not None
            else "All displayed relationships"
        )

        self.summary.setText(
            f"{scope} | "
            f"{len(records):,} relationships | "
            f"{packets:,} packets | "
            f"{format_traffic(traffic)}"
        )

    def _request_endpoint(self, row, column):

        if column not in (0, 1):
            return

        item = self.table.item(row, column)

        if item is not None:

            self.endpoint_requested.emit(
                item.text()
            )
