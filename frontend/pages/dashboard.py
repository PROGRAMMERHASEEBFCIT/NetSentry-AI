from PySide6.QtWidgets import (
    QWidget,
    QFrame,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
)

from frontend.widgets.stat_card import StatCard

from ai_engine.prompt_builder import load_report

# Section 1: Dashboard class


class DashboardPage(QWidget):

    def __init__(self):

        super().__init__()

        self.setup_interface()

        self.refresh_dashboard()

    # Section 2: Dashboard layout

    def setup_interface(self):

        layout = QVBoxLayout(self)

        layout.setContentsMargins(30, 25, 30, 25)

        layout.setSpacing(20)

        # Dashboard heading

        header_layout = QHBoxLayout()

        title = QLabel("Network Dashboard")

        title.setObjectName("pageTitle")

        header_layout.addWidget(title)

        header_layout.addStretch()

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

        refresh_button.clicked.connect(self.refresh_dashboard)

        header_layout.addWidget(refresh_button)

        layout.addLayout(header_layout)

        description = QLabel("Network intelligence from the latest saved capture.")

        description.setObjectName("description")

        layout.addWidget(description)

        # Section 3: Statistics cards

        cards_layout = QGridLayout()

        cards_layout.setSpacing(15)

        self.packet_card = StatCard("TOTAL PACKETS", "--")

        self.traffic_card = StatCard("TRAFFIC VOLUME", "--")

        self.alert_card = StatCard("SECURITY ALERTS", "--", "#FBBF24")

        self.tcp_card = StatCard("TCP PACKETS", "--", "#22D3EE")

        self.udp_card = StatCard("UDP PACKETS", "--", "#A78BFA")

        self.dns_card = StatCard("DNS QUERIES", "--", "#34D399")

        cards_layout.addWidget(self.packet_card, 0, 0)

        cards_layout.addWidget(self.traffic_card, 0, 1)

        cards_layout.addWidget(self.alert_card, 0, 2)

        cards_layout.addWidget(self.tcp_card, 1, 0)

        cards_layout.addWidget(self.udp_card, 1, 1)

        cards_layout.addWidget(self.dns_card, 1, 2)

        layout.addLayout(cards_layout)

        # Section 4: Security status panel

        security_panel = QFrame()

        security_panel.setStyleSheet("""
            QFrame {
                background-color: #111827;
                border: 1px solid #263244;
                border-radius: 12px;
            }

            QLabel {
                background-color: transparent;
                border: none;
            }
        """)

        security_layout = QVBoxLayout(security_panel)

        security_layout.setContentsMargins(20, 15, 20, 15)

        security_title = QLabel("SECURITY STATUS")

        security_title.setStyleSheet("""
            color: #94A3B8;
            font-size: 13px;
        """)

        self.security_status = QLabel("Loading...")

        self.security_status.setStyleSheet("""
            color: #FBBF24;
            font-size: 22px;
            font-weight: bold;
        """)

        self.alert_details = QLabel("")

        self.alert_details.setWordWrap(True)

        security_layout.addWidget(security_title)

        security_layout.addWidget(self.security_status)

        security_layout.addWidget(self.alert_details)

        layout.addWidget(security_panel)

        # Section 5: Report information

        self.report_information = QLabel("")

        self.report_information.setWordWrap(True)

        self.report_information.setObjectName("footer")

        layout.addWidget(self.report_information)

        layout.addStretch()

    # Section 6: Format traffic volume

    def format_bytes(self, total_bytes):

        if total_bytes >= 1_000_000:

            return f"{total_bytes / 1_000_000:.2f} MB"

        elif total_bytes >= 1_000:

            return f"{total_bytes / 1_000:.2f} KB"

        else:

            return f"{total_bytes} B"

    # Section 7: Load actual network statistics

    def refresh_dashboard(self):

        try:

            report = load_report()

            network = report["network_analysis"]

            packets = network["packet_analysis"]

            ports = network["port_analysis"]

            dns = network["dns_analysis"]

            security = report["security_summary"]

            # Prepare values before updating widgets

            total_packets = packets["total_packets"]

            traffic = self.format_bytes(packets["total_bytes"])

            total_alerts = security["total_alerts"]

            tcp_packets = ports["tcp_packets"]

            udp_packets = ports["udp_packets"]

            dns_queries = dns["total_queries"]

            status = security["status"]

            alerts = []

            for alert in security["alerts"]:

                alerts.append(f"{alert['type']} - " f"{alert['severity']}")

            alert_text = "\n".join(alerts)

            report_info = (
                f"Capture: {report['capture_file']}\n"
                f"Report generated: {report['timestamp']}"
            )

            # Update statistics cards

            self.packet_card.set_value(total_packets)

            self.traffic_card.set_value(traffic)

            self.alert_card.set_value(total_alerts)

            self.tcp_card.set_value(tcp_packets)

            self.udp_card.set_value(udp_packets)

            self.dns_card.set_value(dns_queries)

            self.security_status.setText(status)

            if total_alerts > 0:

                self.security_status.setStyleSheet("""
                    color: #FBBF24;
                    font-size: 22px;
                    font-weight: bold;
                """)

                self.alert_details.setText(alert_text)

            else:

                self.security_status.setStyleSheet("""
                    color: #38BDF8;
                    font-size: 22px;
                    font-weight: bold;
                """)

                self.alert_details.setText(
                    "No configured detection thresholds exceeded."
                )

            self.report_information.setText(report_info)

        except Exception as error:

            for card in (
                self.packet_card,
                self.traffic_card,
                self.alert_card,
                self.tcp_card,
                self.udp_card,
                self.dns_card,
            ):

                card.set_value("--")

            self.security_status.setText("Network data unavailable")

            self.alert_details.setText("Unable to load the security report.")

            self.report_information.setText(f"Report Error: {error}")
