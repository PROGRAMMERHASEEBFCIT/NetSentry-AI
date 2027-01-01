from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QFrame,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QStackedWidget,
    QButtonGroup,
    QMessageBox,
    QComboBox,
    QSpinBox,
    QProgressBar,
)

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap

from version import APP_NAME, APP_VERSION

from frontend.styles.theme import DARK_THEME

from frontend.pages.dashboard import DashboardPage
from frontend.pages.network_analytics import NetworkAnalyticsPage
from frontend.pages.security_center import SecurityCenterPage
from frontend.pages.ai_assistant import AIAssistantPage
from frontend.pages.history import HistoryPage
from frontend.pages.reports import ReportsPage
from frontend.pages.settings import SettingsPage
from frontend.pages.live_monitoring import LiveMonitoringPage
from frontend.pages.network_topology import NetworkTopologyPage
from frontend.pages.ids_investigation import IDSInvestigationPage

from frontend.workers.capture_worker import CaptureWorker

from backend.interface_manager import get_active_interfaces

from backend.config_manager import load_settings, DEFAULT_SETTINGS

# Section 1: Main application window


class MainWindow(QMainWindow):

    def __init__(self):

        super().__init__()

        self.capture_worker = None

        self.configuration_error = None

        self.application_settings = self.load_application_settings()

        self.setWindowTitle(f"{APP_NAME} - Network Security Intelligence")

        self.resize(1280, 800)

        self.setMinimumSize(1000, 650)

        self.setStyleSheet(DARK_THEME)

        self.setup_interface()

    # Section 2: Load persistent configuration

    def load_application_settings(self):

        try:

            settings = load_settings()

            self.configuration_error = None

            return settings

        except Exception as error:

            self.configuration_error = str(error)

            return DEFAULT_SETTINGS.copy()

    # Section 3: Application layout

    def setup_interface(self):

        central_widget = QWidget()

        self.setCentralWidget(central_widget)

        main_layout = QHBoxLayout(central_widget)

        main_layout.setContentsMargins(0, 0, 0, 0)

        main_layout.setSpacing(0)

        main_layout.addWidget(self.create_sidebar())

        content_widget = QWidget()

        content_layout = QVBoxLayout(content_widget)

        content_layout.setContentsMargins(0, 0, 0, 0)

        content_layout.setSpacing(0)

        content_layout.addWidget(self.create_header())

        self.monitoring_panel = self.create_monitoring_panel()
        content_layout.addWidget(self.monitoring_panel)

        self.pages = QStackedWidget()

        self.create_pages()

        content_layout.addWidget(self.pages, 1)

        main_layout.addWidget(content_widget, 1)

    # Section 4: Navigation sidebar

    def create_sidebar(self):

        sidebar = QFrame()

        sidebar.setObjectName("sidebar")

        sidebar.setFixedWidth(230)

        layout = QVBoxLayout(sidebar)

        layout.setContentsMargins(18, 25, 18, 20)

        layout.setSpacing(8)

        # Application branding

        icon_path = (
            Path(__file__).resolve().parents[1]
            / "assets"
            / "icons"
            / "netsentry-ai-128.png"
        )

        brand_icon = QLabel()

        pixmap = QPixmap(str(icon_path))

        if not pixmap.isNull():

            brand_icon.setPixmap(
                pixmap.scaled(
                    88,
                    88,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation
                )
            )

        brand_icon.setAlignment(
            Qt.AlignmentFlag.AlignCenter
        )

        layout.addWidget(brand_icon)

        logo = QLabel(APP_NAME)

        logo.setAlignment(
            Qt.AlignmentFlag.AlignCenter
        )

        logo.setObjectName("logo")

        subtitle = QLabel("INTELLIGENT NETWORK DEFENSE")

        subtitle.setWordWrap(True)

        subtitle.setAlignment(
            Qt.AlignmentFlag.AlignCenter
        )

        subtitle.setObjectName("subtitle")

        layout.addWidget(logo)

        layout.addWidget(subtitle)

        layout.addSpacing(15)

        navigation_items = [
            "Dashboard",
            "Network Analytics",
            "Security Center",
            "AI Assistant",
            "History",
            "Reports",
            "Settings",
            "Live Monitoring",
            "Network Topology",
            "IDS Investigation",
        ]

        self.navigation_group = QButtonGroup(self)

        self.navigation_group.setExclusive(True)

        for index, name in enumerate(navigation_items):

            button = QPushButton(name)

            button.setObjectName("navigation")

            button.setCheckable(True)

            button.setMinimumHeight(38)

            self.navigation_group.addButton(button, index)

            button.clicked.connect(lambda checked=False, i=index: self.change_page(i))

            layout.addWidget(button)

            if index == 0:

                button.setChecked(True)

        layout.addStretch()

        footer = QLabel(
            f"{APP_NAME} v{APP_VERSION}\n"
            "Local Intelligence Engine"
        )

        footer.setObjectName("footer")

        layout.addWidget(footer)

        return sidebar

    # Section 5: Application header

    def create_header(self):

        header = QFrame()

        header.setObjectName("header")

        header.setFixedHeight(65)

        layout = QHBoxLayout(header)

        layout.setContentsMargins(25, 0, 25, 0)

        layout.addWidget(QLabel("Network Security Intelligence"))

        layout.addStretch()

        status = QLabel("Desktop Edition")

        status.setObjectName("subtitle")

        layout.addWidget(status)

        return header

    # Section 6: Network monitoring controls

    def create_monitoring_panel(self):

        panel = QFrame()

        panel.setStyleSheet("""

            QFrame {
                background-color: #111827;
                border-bottom: 1px solid #263244;
            }

            QComboBox, QSpinBox {
                background-color: #1E293B;
                color: #E2E8F0;
                border: 1px solid #334155;
                border-radius: 5px;
                padding: 7px;
            }

            QPushButton {
                background-color: #0891B2;
                color: white;
                border-radius: 5px;
                padding: 9px;
                font-weight: bold;
            }

            QPushButton:hover {
                background-color: #06B6D4;
            }

            QPushButton:disabled {
                background-color: #334155;
                color: #94A3B8;
            }

        """)

        layout = QVBoxLayout(panel)

        layout.setContentsMargins(25, 12, 25, 12)

        controls = QHBoxLayout()

        controls.addWidget(QLabel("Interface:"))

        self.interface_selector = QComboBox()

        self.interface_selector.setMinimumWidth(130)

        controls.addWidget(self.interface_selector)

        self.refresh_interfaces_button = QPushButton("Refresh")

        self.refresh_interfaces_button.clicked.connect(self.load_interfaces)

        controls.addWidget(self.refresh_interfaces_button)

        controls.addWidget(QLabel("Duration:"))

        self.duration_selector = QSpinBox()

        self.duration_selector.setRange(5, 300)

        # Load saved capture duration

        self.duration_selector.setValue(self.application_settings["capture_duration"])

        self.duration_selector.setSuffix(" sec")

        controls.addWidget(self.duration_selector)

        controls.addStretch()

        self.start_button = QPushButton("Start Fixed Capture")

        self.start_button.clicked.connect(self.start_monitoring)

        controls.addWidget(self.start_button)

        layout.addLayout(controls)

        self.monitoring_status = QLabel("Ready to monitor network traffic.")

        layout.addWidget(self.monitoring_status)

        self.progress_bar = QProgressBar()

        self.progress_bar.setRange(0, 0)

        self.progress_bar.setTextVisible(False)

        self.progress_bar.setFixedHeight(6)

        self.progress_bar.hide()

        layout.addWidget(self.progress_bar)

        self.load_interfaces()

        return panel

    # Section 7: Network interface discovery

    def load_interfaces(self):

        if self.is_ids_active():
            return

        if self.capture_worker is not None:
            return

        if self.is_live_monitoring_active():
            return

        previous_interface = self.interface_selector.currentText()

        self.interface_selector.clear()

        try:

            interfaces = get_active_interfaces()

            for interface in interfaces:

                name = interface["name"]

                if name.startswith(("wl", "en", "eth")):

                    self.interface_selector.addItem(name)

            index = self.interface_selector.findText(previous_interface)

            if index < 0:

                index = 0 if self.interface_selector.count() > 0 else -1

            if index >= 0:

                self.interface_selector.setCurrentIndex(index)

            available = self.interface_selector.count() > 0

            self.start_button.setEnabled(available and self.configuration_error is None)

            if self.configuration_error is not None:

                self.monitoring_status.setText(
                    "Configuration error. " "Restore valid settings before monitoring."
                )

            elif available:

                self.monitoring_status.setText("Ready to monitor network traffic.")

            else:

                self.monitoring_status.setText("No active physical interface found.")

        except Exception as error:

            self.start_button.setEnabled(False)

            self.monitoring_status.setText(f"Interface discovery error: {error}")

    # Section 8: Initialize all application pages

    def create_pages(self):

        self.dashboard_page = DashboardPage()

        self.network_page = NetworkAnalyticsPage()

        self.security_page = SecurityCenterPage()

        self.ai_page = AIAssistantPage()

        self.history_page = HistoryPage()

        self.reports_page = ReportsPage()

        # Fully functional Settings page

        self.settings_page = SettingsPage()

        self.settings_page.settings_saved.connect(self.apply_application_settings)

        self.live_monitoring_page = LiveMonitoringPage(
            can_start=self.can_start_live_monitoring
        )

        self.live_monitoring_page.active_changed.connect(
            self.live_monitoring_activity_changed
        )

        self.topology_page = NetworkTopologyPage()

        self.ids_page = IDSInvestigationPage(
            can_start=self.can_start_ids_analysis
        )

        self.ids_page.active_changed.connect(
            self.ids_activity_changed
        )

        application_pages = [
            self.dashboard_page,
            self.network_page,
            self.security_page,
            self.ai_page,
            self.history_page,
            self.reports_page,
            self.settings_page,
            self.live_monitoring_page,
            self.topology_page,
            self.ids_page,
        ]

        for page in application_pages:

            self.pages.addWidget(page)

    # Section 9: Apply updated application settings

    def apply_application_settings(self, settings):

        self.application_settings = settings.copy()

        self.configuration_error = None

        self.duration_selector.setValue(settings["capture_duration"])

        self.start_button.setEnabled(
            self.capture_worker is None
            and not self.is_live_monitoring_active()
            and not self.is_ids_active()
            and self.interface_selector.count() > 0
        )

        self.monitoring_status.setText(
            "Settings applied successfully. " "New thresholds apply to future captures."
        )

    # Section 10: Start network monitoring

    def start_monitoring(self):

        if self.is_ids_active():
            return

        if self.capture_worker is not None:

            return

        if self.is_live_monitoring_active():

            QMessageBox.information(
                self,
                "Live Monitoring Active",
                "Stop continuous monitoring before "
                "starting a traditional capture."
            )

            return

        if self.ai_page.is_busy():

            QMessageBox.information(
                self, "AI Processing", "Please wait for the current AI response."
            )

            return

        # Verify saved configuration before capturing

        try:

            self.application_settings = load_settings()

            self.configuration_error = None

        except Exception as error:

            self.configuration_error = str(error)

            self.start_button.setEnabled(False)

            self.monitoring_status.setText("Invalid application configuration.")

            QMessageBox.critical(
                self,
                "Configuration Error",
                f"{error}\n\n" "Open Settings and restore valid values.",
            )

            return

        interface = self.interface_selector.currentText()

        duration = self.duration_selector.value()

        if not interface:

            QMessageBox.warning(
                self, "Interface Required", "Select a network interface."
            )

            return

        confirmation = QMessageBox.question(
            self,
            "Confirm Monitoring",
            f"Capture traffic on {interface} "
            f"for {duration} seconds?\n\n"
            "Only monitor traffic you are "
            "authorized to capture.",
        )

        if confirmation != QMessageBox.StandardButton.Yes:

            return

        if self.is_live_monitoring_active():
            return

        if self.capture_worker is not None:
            return

        if self.ai_page.is_busy():
            return

        if self.is_ids_active():
            return

        self.set_monitoring_state(True)

        self.capture_worker = CaptureWorker(interface, duration)

        self.capture_worker.progress_updated.connect(self.update_monitoring_status)

        self.capture_worker.capture_completed.connect(self.monitoring_completed)

        self.capture_worker.error_occurred.connect(self.monitoring_failed)

        self.capture_worker.finished.connect(self.finish_monitoring)

        self.capture_worker.start()

    # Section 11: Manage monitoring state

    def set_monitoring_state(self, active):

        live_active = self.is_live_monitoring_active()

        ids_active = self.is_ids_active()

        busy = active or live_active or ids_active

        self.start_button.setEnabled(
            not busy
            and self.interface_selector.count() > 0
            and self.configuration_error is None
        )

        self.interface_selector.setEnabled(not busy)

        self.duration_selector.setEnabled(not busy)

        self.refresh_interfaces_button.setEnabled(not busy)

        self.ai_page.setEnabled(not busy)

        self.reports_page.setEnabled(not busy)

        self.settings_page.setEnabled(not busy)

        self.progress_bar.setVisible(active)

        if hasattr(self, "live_monitoring_page"):

            self.live_monitoring_page.set_external_blocked(
                active or ids_active
            )

        if hasattr(self, "ids_page"):

            self.ids_page.set_external_blocked(
                active or live_active
            )

    def is_live_monitoring_active(self):

        page = getattr(
            self,
            "live_monitoring_page",
            None
        )

        return page is not None and page.is_active()

    def is_ids_active(self):

        page = getattr(self, "ids_page", None)

        return page is not None and page.is_active()

    def can_start_ids_analysis(self):

        return (
            self.capture_worker is None
            and not self.is_live_monitoring_active()
            and not self.ai_page.is_busy()
            and not self.is_ids_active()
        )

    def ids_activity_changed(self, active):

        self.set_monitoring_state(
            self.capture_worker is not None
        )

        if active:

            self.monitoring_status.setText(
                "Offline IDS analysis active."
            )

        else:

            self.monitoring_status.setText(
                "IDS processing finished. "
                "See IDS Investigation for results."
            )

    def can_start_live_monitoring(self):

        return (
            self.capture_worker is None
            and not self.ai_page.is_busy()
            and not self.is_live_monitoring_active()
            and not self.is_ids_active()
        )

    def live_monitoring_activity_changed(self, active):

        self.set_monitoring_state(
            self.capture_worker is not None
        )

        if active:

            self.monitoring_status.setText(
                "Continuous monitoring active. "
                "Traditional capture temporarily unavailable."
            )

        else:

            self.monitoring_status.setText(
                "Continuous monitoring finished. "
                "See Live Monitoring for results."
            )

    # Section 12: Monitoring progress

    def update_monitoring_status(self, message):

        self.monitoring_status.setText(message)

    # Section 13: Successful monitoring session

    def monitoring_completed(self, result):

        report = result["report"]

        packets = report["network_analysis"]["packet_analysis"]

        security = report["security_summary"]

        session_id = result["session_id"]

        try:

            self.refresh_application_data()

        except Exception as error:

            self.monitoring_status.setText(
                f"Session {session_id} saved, " f"but refresh failed: {error}"
            )

            return

        self.monitoring_status.setText(
            f"Session {session_id} completed | "
            f"{packets['total_packets']} packets | "
            f"{security['total_alerts']} alerts"
        )

    # Section 14: Monitoring error handling

    def monitoring_failed(self, message):

        self.monitoring_status.setText("Monitoring failed.")

        QMessageBox.critical(self, "Monitoring Error", message)

    # Section 15: Monitoring cleanup

    def finish_monitoring(self):

        if self.capture_worker is not None:

            self.capture_worker.deleteLater()

            self.capture_worker = None

        self.set_monitoring_state(False)

    # Section 16: Automatic application refresh

    def refresh_application_data(self):

        self.dashboard_page.refresh_dashboard()

        self.network_page.refresh_data()

        self.security_page.refresh_data()

        self.history_page.refresh_history()

        self.ai_page.refresh_intelligence()

        self.reports_page.refresh_report()

    # Section 17: Navigation management

    def change_page(self, index):

        self.pages.setCurrentIndex(index)

        self.monitoring_panel.setVisible(
            index not in (7, 8, 9)
        )

        if index == 8:

            self.topology_page.refresh_sessions()

        if index == 9 and not self.is_ids_active():

            self.ids_page.refresh_history()

    # Section 18: Safe application shutdown

    def closeEvent(self, event):

        if self.is_ids_active():

            event.ignore()

            self.change_page(9)

            button = self.navigation_group.button(9)

            if button is not None:
                button.setChecked(True)

            QMessageBox.information(
                self,
                "IDS Analysis Active",
                "Please wait for IDS processing to finish "
                "before closing the application."
            )

            return

        if self.is_live_monitoring_active():

            self.live_monitoring_page.stop_monitoring()

            self.change_page(7)

            button = self.navigation_group.button(7)

            if button is not None:
                button.setChecked(True)

            event.ignore()

            QMessageBox.information(
                self,
                "Stopping Live Monitoring",
                "Continuous monitoring is being stopped safely. "
                "Close the application again once monitoring "
                "has finished."
            )

            return

        if self.capture_worker is not None:

            QMessageBox.information(
                self,
                "Monitoring Active",
                "Please wait for the monitoring " "session to finish.",
            )

            event.ignore()

        elif self.ai_page.is_busy():

            QMessageBox.information(
                self, "AI Processing", "Please wait for the current AI response."
            )

            event.ignore()

        else:

            event.accept()
