import json

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QPlainTextEdit,
    QScrollArea,
)

from frontend.widgets.stat_card import StatCard
from frontend.widgets.data_table import DataTable

from ai_engine.prompt_builder import load_report

# Section 1: Security Center class


class SecurityCenterPage(QWidget):

    def __init__(self):

        super().__init__()

        self.alerts = []

        self.setup_interface()

        self.refresh_data()

    # Section 2: Main interface

    def setup_interface(self):

        outer_layout = QVBoxLayout(self)

        outer_layout.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()

        scroll.setWidgetResizable(True)

        scroll.setStyleSheet("QScrollArea { border: none; }")

        outer_layout.addWidget(scroll)

        content = QWidget()

        scroll.setWidget(content)

        layout = QVBoxLayout(content)

        layout.setContentsMargins(30, 25, 30, 25)

        layout.setSpacing(15)

        # Page header

        header = QHBoxLayout()

        title = QLabel("Security Center")

        title.setObjectName("pageTitle")

        header.addWidget(title)

        header.addStretch()

        refresh_button = QPushButton("Refresh Data")

        refresh_button.setStyleSheet("""
            QPushButton {
                background-color: #164E63;
                color: #67E8F9;
                padding: 10px 18px;
                border-radius: 6px;
                font-weight: bold;
            }

            QPushButton:hover {
                background-color: #155E75;
            }
        """)

        refresh_button.clicked.connect(self.refresh_data)

        header.addWidget(refresh_button)

        layout.addLayout(header)

        description = QLabel(
            "Review rule-based security findings " "from the latest saved capture."
        )

        description.setObjectName("description")

        description.setWordWrap(True)

        layout.addWidget(description)

        # Section 3: Security statistics

        cards = QGridLayout()

        cards.setSpacing(12)

        self.total_card = StatCard("TOTAL ALERTS", "--", "#FBBF24")

        self.info_card = StatCard("INFORMATIONAL", "--", "#38BDF8")

        self.low_card = StatCard("LOW SEVERITY", "--", "#FBBF24")

        cards.addWidget(self.total_card, 0, 0)

        cards.addWidget(self.info_card, 0, 1)

        cards.addWidget(self.low_card, 0, 2)

        layout.addLayout(cards)

        # Section 4: Overall security status

        self.security_status = QLabel("Loading...")

        self.security_status.setStyleSheet("""
            color: #FBBF24;
            font-size: 20px;
            font-weight: bold;
        """)

        self.security_status.setWordWrap(True)

        layout.addWidget(self.security_status)

        # Section 5: Detection engines table

        detector_title = QLabel("Detection Engines")

        detector_title.setStyleSheet("""
            font-size: 18px;
            font-weight: bold;
        """)

        layout.addWidget(detector_title)

        self.detector_table = DataTable(["Detection Engine", "Status", "Alerts"])

        self.detector_table.setMinimumHeight(170)

        layout.addWidget(self.detector_table)

        # Section 6: Security alerts table

        alerts_title = QLabel("Security Alerts")

        alerts_title.setStyleSheet("""
            font-size: 18px;
            font-weight: bold;
        """)

        layout.addWidget(alerts_title)

        self.alert_table = DataTable(["Alert Type", "Severity"])

        self.alert_table.setMinimumHeight(150)

        self.alert_table.cellClicked.connect(self.show_alert_details)

        layout.addWidget(self.alert_table)

        # Section 7: Detailed alert information

        details_title = QLabel("Alert Details")

        details_title.setStyleSheet("""
            font-size: 18px;
            font-weight: bold;
        """)

        layout.addWidget(details_title)

        self.details_box = QPlainTextEdit()

        self.details_box.setReadOnly(True)

        self.details_box.setMinimumHeight(180)

        self.details_box.setStyleSheet("""
            QPlainTextEdit {
                background-color: #111827;
                color: #E2E8F0;
                border: 1px solid #263244;
                border-radius: 8px;
                padding: 12px;
            }
        """)

        layout.addWidget(self.details_box)

        # Section 8: Security disclaimer

        disclaimer = QLabel(
            "Threshold violations indicate observations "
            "that may require investigation. They do not "
            "independently confirm an attack. Absence of "
            "alerts does not guarantee network safety."
        )

        disclaimer.setWordWrap(True)

        disclaimer.setObjectName("description")

        layout.addWidget(disclaimer)

        self.report_information = QLabel("")

        self.report_information.setObjectName("footer")

        self.report_information.setWordWrap(True)

        layout.addWidget(self.report_information)

        layout.addStretch()

    # Section 9: Load security information

    def refresh_data(self):

        try:

            report = load_report()

            security = report["security_summary"]

            analysis = report["security_analysis"]

            self.alerts = security["alerts"]

            informational_count = 0

            low_count = 0

            for alert in self.alerts:

                severity = alert["severity"].lower()

                if severity == "informational":

                    informational_count += 1

                elif severity == "low":

                    low_count += 1

            # Update statistics

            self.total_card.set_value(security["total_alerts"])

            self.info_card.set_value(informational_count)

            self.low_card.set_value(low_count)

            self.security_status.setText(security["status"])

            # Update detection engines

            detector_rows = []

            detector_keys = [
                "icmp_analysis",
                "port_scan_analysis",
                "dns_security_analysis",
            ]

            for key in detector_keys:

                detector = analysis[key]

                detector_rows.append(
                    [detector["detector"], detector["status"], detector["total_alerts"]]
                )

            self.detector_table.set_data(detector_rows)

            # Update alerts table

            alert_rows = []

            for alert in self.alerts:

                alert_rows.append([alert["type"], alert["severity"]])

            self.alert_table.set_data(alert_rows)

            if self.alerts:

                self.alert_table.selectRow(0)

                self.show_alert_details(0, 0)

            else:

                self.details_box.setPlainText(
                    "No configured detection " "thresholds were exceeded."
                )

            self.report_information.setText(
                f"Capture: {report['capture_file']}\n"
                f"Report generated: {report['timestamp']}"
            )

        except Exception as error:

            self.clear_data()

            self.report_information.setText(f"Security Report Error: {error}")

    # Section 10: Display selected alert

    def show_alert_details(self, row, column):

        if row < 0 or row >= len(self.alerts):

            return

        alert = self.alerts[row]

        details = (
            f"Alert: {alert['type']}\n"
            f"Severity: {alert['severity']}\n\n"
            f"Description:\n"
            f"{alert['description']}\n\n"
        )

        details += "Supporting Evidence:\n"

        excluded_keys = ("type", "severity", "description")

        for key, value in alert.items():

            if key not in excluded_keys:

                label = key.replace("_", " ").title()

                if isinstance(value, (list, dict)):

                    value = json.dumps(value)

                details += f"{label}: {value}\n"

        details += (
            "\nRecommended Action:\n"
            "Review the supporting evidence and "
            "investigate relevant network activity "
            "before drawing security conclusions."
        )

        self.details_box.setPlainText(details)

    # Section 11: Handle unavailable data

    def clear_data(self):

        self.alerts = []

        self.total_card.set_value("--")

        self.info_card.set_value("--")

        self.low_card.set_value("--")

        self.detector_table.set_data([])

        self.alert_table.set_data([])

        self.security_status.setText("Security data unavailable")

        self.details_box.setPlainText("Unable to load security findings.")
