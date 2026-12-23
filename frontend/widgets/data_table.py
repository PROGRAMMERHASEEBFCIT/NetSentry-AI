from PySide6.QtWidgets import (
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QAbstractItemView,
)

from PySide6.QtCore import Qt

# Section 1: Reusable data table


class DataTable(QTableWidget):

    def __init__(self, headers):

        super().__init__()

        self.setColumnCount(len(headers))

        self.setHorizontalHeaderLabels(headers)

        self.setAlternatingRowColors(True)

        self.verticalHeader().setVisible(False)

        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)

        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)

        self.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)

        self.setShowGrid(False)

        self.setStyleSheet("""
            QTableWidget {
                background-color: #111827;
                alternate-background-color: #172033;
                color: #E2E8F0;
                border: 1px solid #263244;
                border-radius: 8px;
            }

            QHeaderView::section {
                background-color: #1E293B;
                color: #94A3B8;
                padding: 12px;
                border: none;
                font-weight: bold;
            }

            QTableWidget::item {
                padding: 8px;
            }

            QTableWidget::item:selected {
                background-color: #164E63;
                color: #FFFFFF;
            }
        """)

    # Section 2: Populate table with data

    def set_data(self, rows):

        self.clearContents()

        self.setRowCount(len(rows))

        for row_index, row in enumerate(rows):

            for column_index, value in enumerate(row):

                item = QTableWidgetItem(str(value))

                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

                self.setItem(row_index, column_index, item)

        self.resizeRowsToContents()
