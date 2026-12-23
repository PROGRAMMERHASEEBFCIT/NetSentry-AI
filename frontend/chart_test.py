import sys

from PySide6.QtWidgets import QApplication, QWidget, QVBoxLayout

from frontend.widgets.traffic_chart import TrafficChart

from frontend.styles.theme import DARK_THEME

from ai_engine.prompt_builder import load_report

# Section 1: Application startup


def main():

    app = QApplication(sys.argv)

    window = QWidget()

    window.setWindowTitle("NetSentry AI - Chart Testing")

    window.resize(1000, 850)

    window.setStyleSheet(DARK_THEME)

    layout = QVBoxLayout(window)

    # Section 2: Load network report

    report = load_report()

    network = report["network_analysis"]

    packets = network["packet_analysis"]

    ports = network["port_analysis"]

    # Section 3: Protocol distribution chart

    protocol_distribution = packets["protocol_distribution"]

    protocol_labels = list(protocol_distribution.keys())

    protocol_values = list(protocol_distribution.values())

    protocol_chart = TrafficChart("Protocol Distribution")

    protocol_chart.update_chart(protocol_labels, protocol_values, "#38BDF8")

    layout.addWidget(protocol_chart)

    # Section 4: Transport protocol chart

    transport_chart = TrafficChart("TCP and UDP Traffic")

    transport_chart.update_chart(
        ["TCP", "UDP"], [ports["tcp_packets"], ports["udp_packets"]], "#34D399"
    )

    layout.addWidget(transport_chart)

    # Section 5: Traffic direction chart

    direction = packets["traffic_direction"]

    direction_chart = TrafficChart("Traffic Direction - IPv4 Classification")

    direction_chart.update_chart(
        ["Incoming", "Outgoing", "Other"],
        [
            direction["incoming_packets"],
            direction["outgoing_packets"],
            direction["other_packets"],
        ],
        "#A78BFA",
    )

    layout.addWidget(direction_chart)

    # Section 6: Display window

    window.show()

    return app.exec()


# Section 7: Entry point

if __name__ == "__main__":

    raise SystemExit(main())
