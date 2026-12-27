"""Continuous network monitoring dashboard."""

from time import monotonic

from core.events import EventType

from PySide6.QtCore import QTimer, Signal

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QLabel,
    QPushButton,
    QComboBox,
    QMessageBox,
    QScrollArea
)

from backend.interface_manager import get_active_interfaces

from monitoring.capture_config import CaptureConfig

from frontend.workers.monitoring_worker import MonitoringWorker
from frontend.models.monitoring_history import MonitoringHistory
from frontend.widgets.live_traffic_chart import LiveTrafficChart
from frontend.widgets.stat_card import StatCard
from frontend.widgets.live_security_panel import LiveSecurityPanel


class LiveMonitoringPage(QWidget):

    active_changed = Signal(bool)

    def __init__(self, can_start=None):

        super().__init__()

        self.worker = None
        self.can_start = can_start

        self.history = MonitoringHistory(capacity=120)

        self.started_at = None
        self.stop_requested = False
        self.last_error = None

        self.externally_blocked = False

        self.build_interface()

        self.timer = QTimer(self)
        self.timer.setInterval(500)
        self.timer.timeout.connect(self.update_dashboard)

        self.refresh_interfaces()

    def build_interface(self):

        outer_layout = QVBoxLayout(self)

        outer_layout.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()

        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)

        outer_layout.addWidget(scroll)

        content = QWidget()

        scroll.setWidget(content)

        layout = QVBoxLayout(content)

        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)

        heading = QLabel("Live Network Monitoring")

        heading.setStyleSheet("""
            font-size: 24px;
            font-weight: bold;
            color: #38BDF8;
        """)

        layout.addWidget(heading)

        subtitle = QLabel(
            "Continuous traffic analysis and "
            "real-time network visibility"
        )

        subtitle.setWordWrap(True)

        subtitle.setStyleSheet("color: #94A3B8;")

        layout.addWidget(subtitle)

        controls = QHBoxLayout()

        controls.addWidget(QLabel("Interface:"))

        self.interface_selector = QComboBox()

        self.interface_selector.setMinimumWidth(120)

        controls.addWidget(self.interface_selector)

        self.refresh_button = QPushButton("Refresh Interfaces")

        self.refresh_button.clicked.connect(
            self.refresh_interfaces
        )

        controls.addWidget(self.refresh_button)

        self.clear_button = QPushButton("Clear Dashboard")

        self.clear_button.setToolTip(
            "Clear displayed results without deleting stored data."
        )

        self.clear_button.clicked.connect(
            self.clear_dashboard
        )

        controls.addWidget(self.clear_button)

        controls.addStretch()

        self.start_button = QPushButton("Start Live Monitoring")

        self.start_button.clicked.connect(
            self.start_monitoring
        )

        controls.addWidget(self.start_button)

        self.stop_button = QPushButton("Stop")

        self.stop_button.clicked.connect(
            self.stop_monitoring
        )

        controls.addWidget(self.stop_button)

        layout.addLayout(controls)

        cards = QGridLayout()

        self.packet_card = StatCard(
            "TOTAL PACKETS", "0"
        )

        self.traffic_card = StatCard(
            "TOTAL TRAFFIC", "0 MB", "#34D399"
        )

        self.rate_card = StatCard(
            "PACKET RATE", "--"
        )

        self.bandwidth_card = StatCard(
            "BANDWIDTH", "--", "#34D399"
        )

        self.duration_card = StatCard(
            "DURATION", "00:00:00", "#FBBF24"
        )

        self.state_card = StatCard(
            "STATUS", "IDLE", "#A78BFA"
        )

        cards.addWidget(self.packet_card, 0, 0)
        cards.addWidget(self.traffic_card, 0, 1)
        cards.addWidget(self.rate_card, 0, 2)

        cards.addWidget(self.bandwidth_card, 1, 0)
        cards.addWidget(self.duration_card, 1, 1)
        cards.addWidget(self.state_card, 1, 2)

        layout.addLayout(cards)

        self.packet_chart = LiveTrafficChart(
            title="Live Packet Rate",
            y_label="Packet Rate",
            units="PPS",
            color="#38BDF8"
        )

        self.bandwidth_chart = LiveTrafficChart(
            title="Live Network Bandwidth",
            y_label="Bandwidth",
            units="Mbps",
            color="#34D399"
        )

        layout.addWidget(self.packet_chart)
        layout.addWidget(self.bandwidth_chart)

        self.security_panel = LiveSecurityPanel()

        layout.addWidget(self.security_panel)

        self.processing_label = QLabel(
            "Processed: 0 | Pending: 0 | Failed: 0"
        )

        self.processing_label.setWordWrap(True)

        layout.addWidget(self.processing_label)

        self.status_label = QLabel(
            "Ready to start continuous monitoring."
        )

        self.status_label.setWordWrap(True)

        layout.addWidget(self.status_label)

        notice = QLabel(
            "Rates are measurement-window averages. "
            "Only capture authorized network traffic. "
            "Capture files and measurements remain local."
        )

        notice.setWordWrap(True)

        notice.setStyleSheet(
            "color: #94A3B8; font-size: 12px;"
        )

        layout.addWidget(notice)

        layout.addStretch()

    def is_active(self):

        return self.worker is not None

    def set_external_blocked(self, blocked):

        self.externally_blocked = bool(blocked)

        self.update_controls()

    def update_controls(self):

        active = self.is_active()

        available = self.interface_selector.count() > 0

        self.start_button.setEnabled(
            not active
            and available
            and not self.externally_blocked
        )

        self.stop_button.setEnabled(
            active and not self.stop_requested
        )

        self.interface_selector.setEnabled(not active)

        self.refresh_button.setEnabled(not active)

        self.clear_button.setEnabled(not active)

    def refresh_interfaces(self):

        if self.is_active():
            return

        previous = self.interface_selector.currentText()

        self.interface_selector.clear()

        try:

            interfaces = get_active_interfaces()

            for interface in interfaces:

                name = interface["name"]

                if name.startswith(("wl", "en", "eth")):

                    self.interface_selector.addItem(name)

            index = self.interface_selector.findText(previous)

            if index >= 0:

                self.interface_selector.setCurrentIndex(index)

            if self.interface_selector.count() == 0:

                self.status_label.setText(
                    "No active supported interface found."
                )

            else:

                self.status_label.setText(
                    "Ready to start continuous monitoring."
                )

        except Exception as error:

            self.status_label.setText(
                f"Interface discovery failed: {error}"
            )

        self.update_controls()

    def reset_dashboard(self):

        self.history.clear()

        self.security_panel.clear()

        self.security_panel.update_statistics(
            {},
            "starting"
        )

        self.packet_chart.clear()
        self.bandwidth_chart.clear()

        self.packet_card.set_value("0")
        self.traffic_card.set_value("0 MB")
        self.rate_card.set_value("--")
        self.bandwidth_card.set_value("--")
        self.duration_card.set_value("00:00:00")
        self.state_card.set_value("STARTING")

        self.processing_label.setText(
            "Processed: 0 | Pending: 0 | Failed: 0"
        )

        self.stop_requested = False
        self.last_error = None

    def clear_dashboard(self):

        if self.is_active():
            return

        self.reset_dashboard()

        self.started_at = None

        self.state_card.set_value("IDLE")

        self.security_panel.clear()

        self.status_label.setText(
            "Dashboard cleared. Historical records preserved."
        )

        self.update_controls()

    def start_monitoring(self):

        if self.is_active() or self.externally_blocked:
            return

        if self.can_start is not None and not self.can_start():

            self.status_label.setText(
                "Another application operation is active."
            )

            return

        interface = self.interface_selector.currentText()

        if not interface:
            return

        confirmation = QMessageBox.question(
            self,
            "Confirm Continuous Monitoring",
            f"Start continuous monitoring on {interface}?\n\n"
            "Monitoring continues until stopped.\n"
            "Only capture authorized network traffic."
        )

        if confirmation != QMessageBox.StandardButton.Yes:
            return

        if self.externally_blocked:
            return

        if self.can_start is not None and not self.can_start():
            return

        try:

            config = CaptureConfig(
                interface=interface,
                rotation_seconds=3,
                file_size_kb=5000,
                max_files=20
            )

            self.reset_dashboard()

            self.worker = MonitoringWorker(
                config,
                parent=self
            )

            self.worker.error_occurred.connect(
                self.handle_error
            )

            self.worker.finished.connect(
                self.monitoring_finished
            )

            self.started_at = monotonic()

            self.update_controls()

            self.active_changed.emit(True)

            self.status_label.setText(
                "Starting continuous monitoring..."
            )

            self.timer.start()

            self.worker.start()

        except Exception as error:

            self.handle_error(str(error))

            if self.worker is not None and self.worker.isRunning():

                self.stop_monitoring()

            else:

                self.monitoring_finished()

    def update_dashboard(self):

        if self.worker is None:
            return

        try:

            stats = self.worker.statistics()

            events = self.worker.drain_events(limit=100)

            changed = False

            for event in events:

                if event.event_type == EventType.SECURITY_ALERT:

                    self.security_panel.append_event(event)

                elif self.history.append_event(event):

                    changed = True

            if changed:

                self.packet_chart.update_series(
                    *self.history.packet_series()
                )

                self.bandwidth_chart.update_series(
                    *self.history.bandwidth_series()
                )

            persistence = stats.get("persistence") or {}

            processing = stats.get("worker") or {}

            self.packet_card.set_value(
                f"{persistence.get('total_packets', 0):,}"
            )

            total_bytes = persistence.get("total_bytes", 0)

            self.traffic_card.set_value(
                f"{total_bytes / 1000000:.2f} MB"
            )

            latest = self.history.latest()

            if latest is not None:

                self.rate_card.set_value(
                    f"{latest.packets_per_second:.1f}"
                )

                self.bandwidth_card.set_value(
                    f"{latest.bandwidth_mbps:.3f} Mbps"
                )

            if self.started_at is not None:

                elapsed = int(
                    monotonic() - self.started_at
                )

                hours, remainder = divmod(elapsed, 3600)

                minutes, seconds = divmod(remainder, 60)

                self.duration_card.set_value(
                    f"{hours:02d}:{minutes:02d}:{seconds:02d}"
                )

            status = stats["status"]

            if self.last_error:

                status = "failed"

            elif self.stop_requested and status not in (
                "stopped", "failed"
            ):

                status = "stopping"

            elif status == "idle":

                status = "starting"

            self.state_card.set_value(status.upper())

            self.security_panel.update_statistics(
                persistence.get("security") or {},
                status
            )

            self.processing_label.setText(
                f"Processed: {processing.get('processed', 0)} | "
                f"Pending: {processing.get('pending', 0)} | "
                f"Failed: {processing.get('failed', 0)} | "
                f"Event rejections: "
                f"{persistence.get('event_rejections', 0)}"
            )

            if self.last_error:

                self.status_label.setText(self.last_error)

            else:

                self.status_label.setText(
                    f"Monitoring status: {status.upper()}"
                )

        except Exception as error:

            self.handle_error(
                f"Dashboard update failed: {error}"
            )

            self.stop_monitoring()

    def stop_monitoring(self):

        if self.worker is None:
            return

        self.stop_requested = True

        self.update_controls()

        self.state_card.set_value("STOPPING")

        if not self.last_error:

            self.status_label.setText(
                "Stopping monitoring safely..."
            )

        self.worker.request_stop()

    def handle_error(self, message):

        self.last_error = str(message)

        self.state_card.set_value("FAILED")

        self.status_label.setText(self.last_error)

    def monitoring_finished(self):

        self.timer.stop()

        if self.worker is not None:

            self.update_dashboard()

            stats = self.worker.statistics()

            # Drain remaining events after producer shutdown.
            while stats["event_queue"]["pending"] > 0:

                previous = stats["event_queue"]["pending"]

                self.update_dashboard()

                stats = self.worker.statistics()

                if stats["event_queue"]["pending"] >= previous:
                    break

            if stats.get("last_error"):

                self.handle_error(stats["last_error"])

            if self.last_error:

                self.state_card.set_value("FAILED")

            else:

                self.state_card.set_value(
                    stats["status"].upper()
                )

            self.worker.deleteLater()

            self.worker = None

        self.started_at = None
        self.stop_requested = False

        self.update_controls()

        self.active_changed.emit(False)
