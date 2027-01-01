"""Detailed read-only inspection of persistent IDS alerts."""

from PySide6.QtCore import Qt

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QVBoxLayout,
    QPlainTextEdit
)


class IDSAlertInspector(QWidget):

    FIELD_GROUPS = (
        (
            "ALERT IDENTIFICATION",
            (
                ("Alert ID", "alert_id"),
                ("Execution ID", "execution_id"),
                ("Detection engine", "engine"),
                ("Event timestamp (UTC)", "timestamp")
            )
        ),
        (
            "DETECTION INTELLIGENCE",
            (
                ("Signature", "signature"),
                ("Signature ID", "signature_id"),
                ("Signature revision", "signature_revision"),
                ("Category", "category"),
                ("Normalized severity", "severity"),
                ("Original severity", "original_severity"),
                ("Reported action", "action")
            )
        ),
        (
            "NETWORK INTELLIGENCE",
            (
                ("Source IP", "source_ip"),
                ("Source port", "source_port"),
                ("Destination IP", "destination_ip"),
                ("Destination port", "destination_port"),
                ("Transport protocol", "protocol"),
                ("Application protocol", "application_protocol")
            )
        ),
        (
            "FLOW AND PACKET REFERENCES",
            (
                ("Flow ID", "flow_id"),
                ("Packet number", "packet_number")
            )
        ),
        (
            "EVIDENCE TRACEABILITY",
            (
                ("Evidence ID", "evidence_id"),
                ("EVE line number", "line_number"),
                ("Alert fingerprint", "fingerprint"),
                ("Stored at (UTC)", "created_at")
            )
        )
    )

    def __init__(self, parent=None):

        super().__init__(parent)

        self._alert_id = None

        layout = QVBoxLayout(self)

        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        title = QLabel("Detailed Alert Investigation")

        title.setObjectName("description")

        layout.addWidget(title)

        self.status_label = QLabel()

        self.status_label.setTextFormat(
            Qt.TextFormat.PlainText
        )

        self.status_label.setWordWrap(True)

        layout.addWidget(self.status_label)

        self.details_box = QPlainTextEdit()

        self.details_box.setReadOnly(True)
        self.details_box.setMinimumHeight(320)

        self.details_box.setStyleSheet("""
            QPlainTextEdit {
                background-color: #111827;
                color: #CBD5E1;
                border: 1px solid #263244;
                border-radius: 8px;
                padding: 12px;
                font-family: monospace;
                font-size: 13px;
            }
        """)

        layout.addWidget(self.details_box)

        disclaimer = QLabel(
            "IDS alerts indicate detection-rule matches, "
            "not confirmed compromises. Evidence references "
            "identify stored records and do not independently "
            "establish forensic authenticity."
        )

        disclaimer.setObjectName("description")
        disclaimer.setWordWrap(True)

        layout.addWidget(disclaimer)

        self.clear_alert()

    @staticmethod
    def format_value(value):

        if value is None:

            return "Unavailable"

        return str(value)

    def show_alert(self, alert):

        if not isinstance(alert, dict):

            raise TypeError(
                "Expected an alert record."
            )

        alert_id = alert.get("alert_id")

        if type(alert_id) is not int or alert_id < 1:

            raise ValueError(
                "Invalid alert identifier."
            )

        lines = []

        for heading, fields in self.FIELD_GROUPS:

            lines.append(heading)
            lines.append("-" * 45)

            for label, key in fields:

                value = self.format_value(
                    alert.get(key)
                )

                lines.append(
                    f"{label}: {value}"
                )

            lines.append("")

        self.details_box.setPlainText(
            "\n".join(lines).rstrip()
        )

        self._alert_id = alert_id

        self.status_label.setText(
            f"Inspecting alert {alert_id}"
        )

    def selected_alert_id(self):

        return self._alert_id

    def clear_alert(self):

        self._alert_id = None

        self.status_label.setText(
            "No alert selected."
        )

        self.details_box.setPlainText(
            "Select an alert from the investigation "
            "table to examine its complete metadata."
        )

    def show_unavailable(self):

        self._alert_id = None

        self.status_label.setText(
            "Alert details unavailable."
        )

        self.details_box.clear()
