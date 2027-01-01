from html import escape

"""Interactive table for persistent IDS alerts."""

from PySide6.QtCore import Qt, Signal

from PySide6.QtGui import QColor

from PySide6.QtWidgets import (
    QTableWidget,
    QTableWidgetItem,
    QAbstractItemView,
    QHeaderView
)


class IDSAlertTable(QTableWidget):

    alert_selected = Signal(object)

    MAX_ROWS = 1000

    COLUMNS = (
        ("Alert ID", "alert_id"),
        ("Timestamp (UTC)", "timestamp"),
        ("Severity", "severity"),
        ("Signature", "signature"),
        ("Source IP", "source_ip"),
        ("Destination IP", "destination_ip"),
        ("Protocol", "protocol"),
        ("Action", "action"),
        ("Execution", "execution_id")
    )

    SEVERITY_COLORS = {
        "critical": "#DC2626",
        "high": "#F87171",
        "medium": "#FB923C",
        "low": "#FACC15",
        "informational": "#60A5FA",
        "unclassified": "#94A3B8"
    }

    def __init__(self, parent=None):

        super().__init__(parent)

        self.setColumnCount(len(self.COLUMNS))

        self.setHorizontalHeaderLabels(
            [title for title, key in self.COLUMNS]
        )

        self.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )

        self.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )

        self.setAlternatingRowColors(True)

        self.setSortingEnabled(False)

        self.verticalHeader().setVisible(False)

        self.setMinimumHeight(300)

        header = self.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.Interactive
        )

        header.setSectionResizeMode(
            3,
            QHeaderView.ResizeMode.Stretch
        )

        widths = {
            0: 80,
            1: 210,
            2: 110,
            4: 150,
            5: 150,
            6: 90,
            7: 100,
            8: 90
        }

        for column, width in widths.items():

            self.setColumnWidth(column, width)

        self.setStyleSheet("""
            QTableWidget {
                background-color: #111827;
                alternate-background-color: #172033;
                gridline-color: #263244;
                border: 1px solid #263244;
            }

            QHeaderView::section {
                background-color: #1E293B;
                color: #CBD5E1;
                padding: 8px;
                border: none;
            }

            QTableWidget::item:selected {
                background-color: #164E63;
                color: #FFFFFF;
            }
        """)

        self.itemSelectionChanged.connect(
            self.emit_selected_alert
        )

    def set_alerts(self, alerts):

        if not isinstance(alerts, list):

            raise TypeError(
                "Expected a list of alert records."
            )

        if len(alerts) > self.MAX_ROWS:

            raise ValueError(
                "Alert table row limit exceeded."
            )

        seen_ids = set()

        for alert in alerts:

            if not isinstance(alert, dict):

                raise TypeError(
                    "Invalid alert record."
                )

            alert_id = alert.get("alert_id")

            if type(alert_id) is not int or alert_id < 1:

                raise ValueError(
                    "Invalid alert identifier."
                )

            if alert_id in seen_ids:

                raise ValueError(
                    "Duplicate alert identifier."
                )

            seen_ids.add(alert_id)

        self.blockSignals(True)
        self.setUpdatesEnabled(False)

        try:

            self.clearSelection()

            self.clearContents()

            self.setRowCount(len(alerts))

            for row, alert in enumerate(alerts):

                for column, (_, key) in enumerate(
                    self.COLUMNS
                ):

                    value = alert.get(key)

                    text = (
                        "—" if value is None
                        else str(value)
                    )

                    item = QTableWidgetItem(text)

                    item.setToolTip("<qt>" + escape(text) + "</qt>")

                    if key == "alert_id":

                        item.setData(
                            Qt.ItemDataRole.UserRole,
                            alert["alert_id"]
                        )

                    if key == "severity":

                        color = self.SEVERITY_COLORS.get(
                            text,
                            "#94A3B8"
                        )

                        item.setForeground(
                            QColor(color)
                        )

                    self.setItem(
                        row,
                        column,
                        item
                    )

        finally:

            self.setUpdatesEnabled(True)

            self.blockSignals(False)

        self.alert_selected.emit(None)

    def selected_alert_id(self):

        rows = self.selectionModel().selectedRows()

        if not rows:

            return None

        row = rows[0].row()

        item = self.item(row, 0)

        if item is None:

            return None

        return item.data(
            Qt.ItemDataRole.UserRole
        )

    def emit_selected_alert(self):

        self.alert_selected.emit(
            self.selected_alert_id()
        )

    def clear_alerts(self):

        self.set_alerts([])
