"""Validated investigation filters for persistent IDS alerts."""

from PySide6.QtCore import Signal, Qt

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QComboBox,
    QLineEdit,
    QPushButton,
    QHBoxLayout,
    QVBoxLayout
)

from ids.alert_model import AlertSeverity
from ids.alert_validators import normalize_ip


class IDSFilters(QWidget):

    filters_changed = Signal()

    def __init__(self, parent=None):

        super().__init__(parent)

        self._severity = None
        self._endpoint = None
        self._limit = 500

        layout = QVBoxLayout(self)

        layout.setContentsMargins(0, 0, 0, 0)

        controls = QHBoxLayout()

        self.severity_selector = QComboBox()

        self.severity_selector.addItem(
            "All severities",
            None
        )

        for severity in AlertSeverity:

            self.severity_selector.addItem(
                severity.value.capitalize(),
                severity.value
            )

        self.endpoint_input = QLineEdit()

        self.endpoint_input.setPlaceholderText(
            "Source or destination IPv4 / IPv6"
        )

        self.endpoint_input.setMaxLength(128)

        self.limit_selector = QComboBox()

        for limit in (100, 250, 500, 1000):

            self.limit_selector.addItem(
                str(limit),
                limit
            )

        self.limit_selector.setCurrentIndex(2)

        self.apply_button = QPushButton(
            "Apply Filters"
        )

        self.reset_button = QPushButton(
            "Reset"
        )

        controls.addWidget(QLabel("Severity"))
        controls.addWidget(self.severity_selector)

        controls.addWidget(
            self.endpoint_input, 1
        )

        controls.addWidget(QLabel("Limit"))
        controls.addWidget(self.limit_selector)

        controls.addWidget(self.apply_button)
        controls.addWidget(self.reset_button)

        layout.addLayout(controls)

        self.status_label = QLabel(
            "No additional filters applied."
        )

        self.status_label.setTextFormat(
            Qt.TextFormat.PlainText
        )

        self.status_label.setWordWrap(True)

        layout.addWidget(self.status_label)

        self.apply_button.clicked.connect(
            self.apply_filters
        )

        self.reset_button.clicked.connect(
            self.reset_filters
        )

        self.endpoint_input.returnPressed.connect(
            self.apply_filters
        )

    def apply_filters(self):

        raw_endpoint = (
            self.endpoint_input.text().strip()
        )

        try:

            endpoint = (
                normalize_ip(raw_endpoint)
                if raw_endpoint
                else None
            )

        except ValueError:

            self.status_label.setText(
                "Invalid IP address. "
                "Previous filters remain active."
            )

            return False

        self._severity = (
            self.severity_selector.currentData()
        )

        self._endpoint = endpoint

        self._limit = (
            self.limit_selector.currentData()
        )

        if endpoint is not None:

            self.endpoint_input.setText(endpoint)

        severity_label = (
            self._severity or "all"
        )

        endpoint_label = (
            self._endpoint or "all"
        )

        self.status_label.setText(
            f"Active filters: "
            f"severity={severity_label}, "
            f"endpoint={endpoint_label}, "
            f"limit={self._limit}"
        )

        self.filters_changed.emit()

        return True

    def reset_filters(self):

        self.severity_selector.setCurrentIndex(0)

        self.endpoint_input.clear()

        self.limit_selector.setCurrentIndex(2)

        self.apply_filters()

    def query_parameters(self):

        return {
            "severity": self._severity,
            "endpoint": self._endpoint,
            "limit": self._limit
        }
