import json
import os
import tempfile

from pathlib import Path

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QPlainTextEdit,
    QFileDialog,
    QMessageBox,
    QScrollArea,
)

from frontend.widgets.stat_card import StatCard

from ai_engine.prompt_builder import load_report

from backend.pdf_generator import generate_pdf

# Section 1: Reports page


class ReportsPage(QWidget):

    def __init__(self):

        super().__init__()

        self.report = None

        self.setup_interface()

        self.refresh_report()

    # Section 2: Graphical interface

    def setup_interface(self):

        main_layout = QVBoxLayout(self)

        scroll_area = QScrollArea()

        scroll_area.setWidgetResizable(True)

        content = QWidget()

        layout = QVBoxLayout(content)

        layout.setContentsMargins(25, 20, 25, 20)

        layout.setSpacing(15)

        # Page heading

        title = QLabel("Security Reports")

        title.setObjectName("pageTitle")

        layout.addWidget(title)

        description = QLabel("Review and export network security reports.")

        description.setObjectName("description")

        description.setWordWrap(True)

        layout.addWidget(description)

        # Section 3: Statistical cards

        cards_layout = QHBoxLayout()

        self.packet_card = StatCard("Total Packets", "--")

        self.traffic_card = StatCard("Total Traffic", "--")

        self.alert_card = StatCard("Security Alerts", "--")

        cards_layout.addWidget(self.packet_card)

        cards_layout.addWidget(self.traffic_card)

        cards_layout.addWidget(self.alert_card)

        layout.addLayout(cards_layout)

        # Section 4: Report information

        self.report_information = QLabel("Loading report information...")

        self.report_information.setWordWrap(True)

        layout.addWidget(self.report_information)

        # Section 5: Report preview

        preview_title = QLabel("Report Preview")

        preview_title.setObjectName("description")

        layout.addWidget(preview_title)

        self.preview_box = QPlainTextEdit()

        self.preview_box.setReadOnly(True)

        self.preview_box.setMinimumHeight(350)

        layout.addWidget(self.preview_box)

        # Section 6: Export controls

        buttons_layout = QHBoxLayout()

        self.refresh_button = QPushButton("Refresh Report")

        self.refresh_button.clicked.connect(self.refresh_report)

        self.json_button = QPushButton("Export JSON")

        self.json_button.setEnabled(False)

        self.json_button.clicked.connect(self.export_json)

        self.pdf_button = QPushButton("Export PDF")

        self.pdf_button.setEnabled(False)

        self.pdf_button.clicked.connect(self.export_pdf)

        self.pdf_button.setToolTip("Export a professional PDF security report")

        buttons_layout.addWidget(self.refresh_button)

        buttons_layout.addStretch()

        buttons_layout.addWidget(self.json_button)

        buttons_layout.addWidget(self.pdf_button)

        layout.addLayout(buttons_layout)

        # Section 7: Status information

        self.status_label = QLabel("Ready")

        self.status_label.setWordWrap(True)

        layout.addWidget(self.status_label)

        layout.addStretch()

        scroll_area.setWidget(content)

        main_layout.addWidget(scroll_area)

    # Section 8: Format network traffic

    def format_bytes(self, value):

        if value >= 1000000000:

            return f"{value / 1000000000:.2f} GB"

        elif value >= 1000000:

            return f"{value / 1000000:.2f} MB"

        elif value >= 1000:

            return f"{value / 1000:.2f} KB"

        return f"{value} B"

    # Section 9: Refresh report data

    def refresh_report(self):

        try:

            self.report = load_report()

            network = self.report["network_analysis"]

            packets = network["packet_analysis"]

            security = self.report["security_summary"]

            # Update statistical cards

            self.packet_card.set_value(packets["total_packets"])

            self.traffic_card.set_value(self.format_bytes(packets["total_bytes"]))

            self.alert_card.set_value(security["total_alerts"])

            # Update report information

            self.report_information.setText(
                f"Capture: {self.report['capture_file']}\n"
                f"Timestamp: {self.report['timestamp']}\n"
                f"Security Status: {security['status']}"
            )

            # Update report preview

            self.preview_box.setPlainText(self.build_report_preview())

            # Enable export buttons

            self.json_button.setEnabled(True)

            self.pdf_button.setEnabled(True)

            self.status_label.setText("Latest security report loaded.")

        except Exception as error:

            self.report = None

            self.packet_card.set_value("--")

            self.traffic_card.set_value("--")

            self.alert_card.set_value("--")

            self.report_information.setText("Report unavailable.")

            self.preview_box.clear()

            self.json_button.setEnabled(False)

            self.pdf_button.setEnabled(False)

            self.status_label.setText(f"Report loading error: {error}")

    # Section 10: Generate readable report preview

    def build_report_preview(self):

        network = self.report["network_analysis"]

        security = self.report["security_summary"]

        packets = network["packet_analysis"]

        dns = network["dns_analysis"]

        ports = network["port_analysis"]

        lines = [
            "NETSENTRY AI",
            "NETWORK SECURITY REPORT",
            "=" * 50,
            "",
            "1. NETWORK OVERVIEW",
            "-" * 50,
            f"Total packets: {packets['total_packets']}",
            f"Total bytes: {packets['total_bytes']}",
            f"TCP packets: {ports['tcp_packets']}",
            f"UDP packets: {ports['udp_packets']}",
            f"DNS queries: {dns['total_queries']}",
            f"Unique domains: {dns['unique_domains']}",
            "",
            "2. PROTOCOL DISTRIBUTION",
            "-" * 50,
        ]

        # Add protocol statistics

        protocols = packets["protocol_distribution"]

        for protocol, count in sorted(
            protocols.items(), key=lambda item: item[1], reverse=True
        ):

            lines.append(f"{protocol}: {count} packets")

        # Add security findings

        lines.extend(
            [
                "",
                "3. SECURITY FINDINGS",
                "-" * 50,
                f"Status: {security['status']}",
                f"Total alerts: {security['total_alerts']}",
            ]
        )

        if packets["total_packets"] == 0:

            lines.append("Insufficient capture data.")

        elif security["alerts"]:

            for alert in security["alerts"]:

                lines.extend(
                    [
                        "",
                        f"Alert: {alert['type']}",
                        f"Severity: {alert['severity']}",
                        alert.get("description", ""),
                    ]
                )

                # Include supporting alert evidence

                for key, value in alert.items():

                    if key not in ("type", "severity", "description"):

                        label = key.replace("_", " ").title()

                        lines.append(f"{label}: {value}")

        else:

            lines.append("No configured detection thresholds " "were exceeded.")

        # Add detection limitations

        lines.extend(
            [
                "",
                "4. DETECTION LIMITATIONS",
                "-" * 50,
                "This report is based on captured traffic "
                "and configured detection rules.",
                "The absence of alerts does not guarantee "
                "the absence of malicious activity.",
                "Further investigation may be required.",
                "",
                "=" * 50,
                "Generated by NetSentry AI",
            ]
        )

        return "\n".join(lines)

    # Section 11: Select export destination

    def select_export_path(self, extension):

        capture_name = Path(self.report["capture_file"]).stem

        default_filename = f"NetSentry_{capture_name}.{extension}"

        filename, _ = QFileDialog.getSaveFileName(
            self,
            f"Export {extension.upper()} Security Report",
            default_filename,
            f"{extension.upper()} Files (*.{extension})",
        )

        if not filename:

            return None

        original_path = Path(filename)

        path = original_path

        if path.suffix.lower() != f".{extension}":

            path = path.with_suffix(f".{extension}")

        # Confirm overwrite if extension correction
        # changed the selected destination

        if path != original_path and path.exists():

            confirmation = QMessageBox.question(
                self,
                "Confirm Overwrite",
                f"The file already exists:\n\n"
                f"{path}\n\n"
                "Do you want to replace it?",
            )

            if confirmation != QMessageBox.StandardButton.Yes:

                return None

        return path

    # Section 12: Export JSON report

    def export_json(self):

        if self.report is None:

            return

        temporary_path = None

        try:

            path = self.select_export_path("json")

            if path is None:

                return

            # Write report to a private temporary file

            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=path.parent, suffix=".tmp", delete=False
            ) as file:

                temporary_path = Path(file.name)

                json.dump(self.report, file, indent=4)

            # Replace destination only after writing succeeds

            os.replace(temporary_path, path)

            self.status_label.setText(f"JSON exported: {path}")

            QMessageBox.information(
                self,
                "JSON Export Successful",
                f"Security report saved successfully:\n\n" f"{path}",
            )

        except Exception as error:

            self.status_label.setText("JSON export failed.")

            QMessageBox.critical(self, "JSON Export Error", str(error))

        finally:

            if temporary_path is not None:

                temporary_path.unlink(missing_ok=True)

    # Section 13: Export PDF report

    def export_pdf(self):

        if self.report is None:

            return

        try:

            path = self.select_export_path("pdf")

            if path is None:

                return

            self.status_label.setText("Generating PDF report...")

            # Execute PDF generation engine

            result = generate_pdf(self.report, path)

            # Display successful export

            self.status_label.setText(f"PDF exported: {result}")

            QMessageBox.information(
                self,
                "PDF Export Successful",
                f"Security report saved successfully:\n\n" f"{result}",
            )

        except Exception as error:

            self.status_label.setText("PDF export failed.")

            QMessageBox.critical(self, "PDF Export Error", str(error))
