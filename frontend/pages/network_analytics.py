from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QTabWidget,
    QScrollArea,
)

from frontend.widgets.traffic_chart import TrafficChart
from frontend.widgets.data_table import DataTable

from ai_engine.prompt_builder import load_report

# Section 1: Network analytics page


class NetworkAnalyticsPage(QWidget):

    def __init__(self):

        super().__init__()

        self.setup_interface()

        self.refresh_data()

    # Section 2: Main page layout

    def setup_interface(self):

        layout = QVBoxLayout(self)

        layout.setContentsMargins(30, 25, 30, 25)

        layout.setSpacing(15)

        header = QHBoxLayout()

        title = QLabel("Network Analytics")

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

        description = QLabel("Detailed analysis of the latest saved network capture.")

        description.setObjectName("description")

        description.setWordWrap(True)

        layout.addWidget(description)

        # Section 3: Create navigation tabs

        self.tabs = QTabWidget()

        self.tabs.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #263244;
                border-radius: 6px;
            }

            QTabBar::tab {
                background-color: #111827;
                color: #94A3B8;
                padding: 12px 20px;
                margin-right: 3px;
            }

            QTabBar::tab:selected {
                background-color: #164E63;
                color: #67E8F9;
            }

            QTabBar::tab:hover {
                background-color: #1E293B;
            }
        """)

        self.tabs.addTab(self.create_traffic_tab(), "Traffic Overview")

        self.tabs.addTab(self.create_dns_tab(), "DNS Analysis")

        self.tabs.addTab(self.create_port_tab(), "Port Analysis")

        self.tabs.addTab(self.create_ip_tab(), "IP Analysis")

        layout.addWidget(self.tabs, 1)

        self.status_label = QLabel("")

        self.status_label.setObjectName("footer")

        self.status_label.setWordWrap(True)

        layout.addWidget(self.status_label)

    # Section 4: Traffic overview tab

    def create_traffic_tab(self):

        scroll_area = QScrollArea()

        scroll_area.setWidgetResizable(True)

        scroll_area.setStyleSheet("QScrollArea { border: none; }")

        page = QWidget()

        layout = QVBoxLayout(page)

        layout.setSpacing(15)

        self.protocol_chart = TrafficChart("Protocol Distribution")

        self.transport_chart = TrafficChart("TCP and UDP Traffic")

        self.direction_chart = TrafficChart("Traffic Direction - IPv4 Classification")

        layout.addWidget(self.protocol_chart)

        layout.addWidget(self.transport_chart)

        layout.addWidget(self.direction_chart)

        note = QLabel(
            "Protocol labels and transport counts represent "
            "different classifications. Other traffic may "
            "include IPv6 and non-IP packets."
        )

        note.setWordWrap(True)

        note.setObjectName("description")

        layout.addWidget(note)

        scroll_area.setWidget(page)

        return scroll_area

    # Section 5: DNS analysis tab

    def create_dns_tab(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        self.dns_summary = QLabel("")

        layout.addWidget(self.dns_summary)

        self.dns_table = DataTable(["Queried Domain", "Query Count"])

        layout.addWidget(self.dns_table, 2)

        title = QLabel("DNS Query Types")

        layout.addWidget(title)

        self.dns_type_table = DataTable(["Query Type", "Count"])

        layout.addWidget(self.dns_type_table, 1)

        note = QLabel(
            "DNS queries do not necessarily indicate "
            "websites deliberately visited by the user."
        )

        note.setWordWrap(True)

        note.setObjectName("description")

        layout.addWidget(note)

        return page

    # Section 6: Port analysis tab

    def create_port_tab(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        tcp_title = QLabel("TCP Destination Ports")

        layout.addWidget(tcp_title)

        self.tcp_table = DataTable(["Port", "Associated Service", "Packets"])

        layout.addWidget(self.tcp_table)

        udp_title = QLabel("UDP Destination Ports")

        layout.addWidget(udp_title)

        self.udp_table = DataTable(["Port", "Associated Service", "Packets"])

        layout.addWidget(self.udp_table)

        note = QLabel(
            "Service names are inferred from port numbers "
            "and do not confirm the actual application."
        )

        note.setWordWrap(True)

        note.setObjectName("description")

        layout.addWidget(note)

        return page

    # Section 7: IP analysis tab

    def create_ip_tab(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        self.ip_summary = QLabel("")

        self.ip_summary.setWordWrap(True)

        layout.addWidget(self.ip_summary)

        title = QLabel("Top Destination IP Addresses")

        layout.addWidget(title)

        self.ip_table = DataTable(["IP Address", "Packets", "Traffic Volume"])

        layout.addWidget(self.ip_table)

        return page

    # Section 8: Refresh network information

    def refresh_data(self):

        try:

            report = load_report()

            network = report["network_analysis"]

            packets = network["packet_analysis"]

            dns = network["dns_analysis"]

            ports = network["port_analysis"]

            self.update_traffic(packets, ports)

            self.update_dns(dns)

            self.update_ports(ports)

            self.update_ip(packets)

            self.status_label.setText(
                f"Capture: {report['capture_file']} | " f"Report: {report['timestamp']}"
            )

        except Exception as error:

            self.clear_data()

            self.status_label.setText(f"Network Analytics Error: {error}")

    # Section 9: Update traffic charts

    def update_traffic(self, packets, ports):

        protocols = packets["protocol_distribution"]

        self.protocol_chart.update_chart(
            list(protocols.keys()), list(protocols.values()), "#38BDF8"
        )

        self.transport_chart.update_chart(
            ["TCP", "UDP"], [ports["tcp_packets"], ports["udp_packets"]], "#34D399"
        )

        direction = packets["traffic_direction"]

        self.direction_chart.update_chart(
            ["Incoming", "Outgoing", "Other"],
            [
                direction["incoming_packets"],
                direction["outgoing_packets"],
                direction["other_packets"],
            ],
            "#A78BFA",
        )

    # Section 10: Update DNS tables

    def update_dns(self, dns):

        self.dns_summary.setText(
            f"Total Queries: {dns['total_queries']} | "
            f"Unique Domains: {dns['unique_domains']}"
        )

        domain_rows = []

        for domain, count in dns["domain_counts"].items():

            domain_rows.append([domain, count])

        self.dns_table.set_data(domain_rows)

        query_types = {
            "1": "A",
            "2": "NS",
            "5": "CNAME",
            "12": "PTR",
            "15": "MX",
            "16": "TXT",
            "28": "AAAA",
            "33": "SRV",
            "65": "HTTPS",
        }

        type_rows = []

        for query_type, count in dns["query_type_counts"].items():

            type_name = query_types.get(str(query_type), str(query_type))

            type_rows.append([type_name, count])

        self.dns_type_table.set_data(type_rows)

    # Section 11: Update port tables

    def update_ports(self, ports):

        tcp_rows = []

        for entry in ports["tcp_destination_ports"]:

            tcp_rows.append([entry["port"], entry["service"], entry["packets"]])

        self.tcp_table.set_data(tcp_rows)

        udp_rows = []

        for entry in ports["udp_destination_ports"]:

            udp_rows.append([entry["port"], entry["service"], entry["packets"]])

        self.udp_table.set_data(udp_rows)

    # Section 12: Update IP information

    def update_ip(self, packets):

        ip_analysis = packets["ip_analysis"]

        self.ip_summary.setText(
            f"IPv4: {ip_analysis['ipv4_packets']} packets | "
            f"IPv6: {ip_analysis['ipv6_packets']} packets | "
            f"Non-IP: {ip_analysis['non_ip_packets']} packets"
        )

        ip_rows = []

        for entry in packets["top_destinations"]:

            ip_rows.append(
                [entry["ip_address"], entry["packets"], f"{entry['bytes']:,} B"]
            )

        self.ip_table.set_data(ip_rows)

    # Section 13: Clear unavailable data

    def clear_data(self):

        self.protocol_chart.update_chart([], [])

        self.transport_chart.update_chart([], [])

        self.direction_chart.update_chart([], [])

        for table in (
            self.dns_table,
            self.dns_type_table,
            self.tcp_table,
            self.udp_table,
            self.ip_table,
        ):

            table.set_data([])

        self.dns_summary.setText("DNS data unavailable")

        self.ip_summary.setText("IP data unavailable")
