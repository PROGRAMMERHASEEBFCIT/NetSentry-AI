import json

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QPlainTextEdit,
    QScrollArea,
)

from frontend.widgets.stat_card import StatCard
from frontend.widgets.traffic_chart import TrafficChart
from frontend.widgets.data_table import DataTable

from database.db_manager import initialize_database

from database.history_manager import get_sessions, get_alerts, get_protocols

# Section 1: History page class


class HistoryPage(QWidget):

    def __init__(self):

        super().__init__()

        self.sessions = []

        self.setup_interface()

        self.refresh_history()

    # Section 2: Create graphical interface

    def setup_interface(self):

        main_layout = QVBoxLayout(self)

        scroll_area = QScrollArea()

        scroll_area.setWidgetResizable(True)

        content = QWidget()

        layout = QVBoxLayout(content)

        layout.setContentsMargins(25, 20, 25, 20)

        layout.setSpacing(15)

        # Page heading

        header = QHBoxLayout()

        title = QLabel("Monitoring History")

        title.setObjectName("pageTitle")

        header.addWidget(title)

        header.addStretch()

        refresh_button = QPushButton("Refresh History")

        refresh_button.clicked.connect(self.refresh_history)

        header.addWidget(refresh_button)

        layout.addLayout(header)

        # Description

        description = QLabel(
            "Review previous monitoring sessions " "and historical network activity."
        )

        description.setObjectName("description")

        description.setWordWrap(True)

        layout.addWidget(description)

        # Section 3: Statistical cards

        cards_layout = QHBoxLayout()

        self.session_card = StatCard("Recent Sessions", "0")

        self.packet_card = StatCard("Average Packets", "0")

        self.traffic_card = StatCard("Average Traffic", "0")

        self.alert_card = StatCard("Average Alerts", "0")

        cards_layout.addWidget(self.session_card)

        cards_layout.addWidget(self.packet_card)

        cards_layout.addWidget(self.traffic_card)

        cards_layout.addWidget(self.alert_card)

        layout.addLayout(cards_layout)

        # Section 4: Historical traffic chart

        self.history_chart = TrafficChart("Packets per Monitoring Session")

        layout.addWidget(self.history_chart)

        # Section 5: Session history table

        table_title = QLabel("Recent Monitoring Sessions")

        table_title.setObjectName("description")

        layout.addWidget(table_title)

        self.session_table = DataTable(
            ["Session", "Timestamp", "Packets", "Traffic", "Alerts", "Status"]
        )

        self.session_table.setMinimumHeight(250)

        self.session_table.cellClicked.connect(self.show_session_details)

        layout.addWidget(self.session_table)

        # Section 6: Session details

        details_title = QLabel("Selected Session Details")

        details_title.setObjectName("description")

        layout.addWidget(details_title)

        self.details_box = QPlainTextEdit()

        self.details_box.setReadOnly(True)

        self.details_box.setMinimumHeight(220)

        layout.addWidget(self.details_box)

        # Section 7: Status and disclaimer

        disclaimer = QLabel(
            "Historical records may include repeated "
            "analysis of the same capture file."
        )

        disclaimer.setWordWrap(True)

        disclaimer.setObjectName("description")

        layout.addWidget(disclaimer)

        self.status_label = QLabel("Loading history...")

        self.status_label.setWordWrap(True)

        layout.addWidget(self.status_label)

        layout.addStretch()

        scroll_area.setWidget(content)

        main_layout.addWidget(scroll_area)

    # Section 8: Format traffic volume

    def format_bytes(self, value):

        if value >= 1000000000:

            return f"{value / 1000000000:.2f} GB"

        elif value >= 1000000:

            return f"{value / 1000000:.2f} MB"

        elif value >= 1000:

            return f"{value / 1000:.2f} KB"

        return f"{value} B"

    # Section 9: Refresh historical data

    def refresh_history(self):

        try:

            initialize_database()

            self.sessions = get_sessions(limit=10)

            session_count = len(self.sessions)

            self.session_card.set_value(session_count)

            if session_count == 0:

                self.packet_card.set_value("0")

                self.traffic_card.set_value("0")

                self.alert_card.set_value("0")

                self.session_table.set_data([])

                self.history_chart.update_chart([], [])

                self.details_box.clear()

                self.status_label.setText("No monitoring sessions available.")

                return

            # Calculate historical averages

            average_packets = (
                sum(session["total_packets"] for session in self.sessions)
                / session_count
            )

            average_bytes = (
                sum(session["total_bytes"] for session in self.sessions) / session_count
            )

            average_alerts = (
                sum(session["total_alerts"] for session in self.sessions)
                / session_count
            )

            # Update statistical cards

            self.packet_card.set_value(f"{average_packets:.0f}")

            self.traffic_card.set_value(self.format_bytes(average_bytes))

            self.alert_card.set_value(f"{average_alerts:.2f}")

            # Update historical chart

            chronological_sessions = list(reversed(self.sessions))

            labels = [str(session["session_id"]) for session in chronological_sessions]

            values = [session["total_packets"] for session in chronological_sessions]

            self.history_chart.update_chart(labels, values)

            # Update session table

            rows = []

            for session in self.sessions:

                rows.append(
                    [
                        session["session_id"],
                        session["timestamp"],
                        session["total_packets"],
                        self.format_bytes(session["total_bytes"]),
                        session["total_alerts"],
                        session["security_status"],
                    ]
                )

            self.session_table.set_data(rows)

            self.session_table.selectRow(0)

            self.show_session_details(0, 0)

            self.status_label.setText(f"Loaded {session_count} recent sessions.")

        except Exception as error:

            self.sessions = []

            self.session_card.set_value("--")

            self.packet_card.set_value("--")

            self.traffic_card.set_value("--")

            self.alert_card.set_value("--")

            self.session_table.set_data([])

            self.details_box.clear()

            self.status_label.setText(f"History loading error: {error}")

    # Section 10: Display selected session details

    def show_session_details(self, row, column):

        if row < 0 or row >= len(self.sessions):

            return

        try:

            session = self.sessions[row]

            session_id = session["session_id"]

            alerts = get_alerts(session_id)

            protocols = get_protocols(session_id)

            lines = [
                f"Session ID: {session_id}",
                f"Timestamp: {session['timestamp']}",
                f"Capture file: {session['capture_file']}",
                f"Total packets: {session['total_packets']}",
                f"Total bytes: {session['total_bytes']}",
                f"Total alerts: {session['total_alerts']}",
                f"Security status: {session['security_status']}",
                "",
                "PROTOCOL DISTRIBUTION",
                "-" * 40,
            ]

            for protocol, count in protocols.items():

                lines.append(f"{protocol}: {count}")

            lines.append("")

            lines.append("SECURITY ALERTS")

            lines.append("-" * 40)

            if alerts:

                for alert in alerts:

                    lines.append(json.dumps(alert, indent=4))

            else:

                lines.append("No stored security alerts.")

            # Check historical record consistency

            if sum(protocols.values()) != session["total_packets"]:

                lines.append("\nWarning: Incomplete protocol records.")

            if len(alerts) != session["total_alerts"]:

                lines.append("\nWarning: Incomplete alert records.")

            self.details_box.setPlainText("\n".join(lines))

        except Exception as error:

            self.details_box.setPlainText(f"Session details error: {error}")
