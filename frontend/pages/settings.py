from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QFormLayout,
    QGroupBox,
    QSpinBox,
    QScrollArea,
    QMessageBox,
)

from PySide6.QtCore import Signal

from backend.config_manager import (
    load_settings,
    save_settings,
    reset_settings,
    SETTING_RANGES,
    CONFIG_PATH,
)

from ai_engine.ai_client import MODEL_NAME

# Section 1: Settings page


class SettingsPage(QWidget):

    settings_saved = Signal(dict)

    def __init__(self):

        super().__init__()

        self.setting_controls = {}

        self.setup_interface()

        self.reload_settings()

    # Section 2: Main settings interface

    def setup_interface(self):

        main_layout = QVBoxLayout(self)

        main_layout.setContentsMargins(0, 0, 0, 0)

        scroll_area = QScrollArea()

        scroll_area.setWidgetResizable(True)

        scroll_area.setFrameShape(QScrollArea.Shape.NoFrame)

        content = QWidget()

        layout = QVBoxLayout(content)

        layout.setContentsMargins(25, 20, 25, 20)

        layout.setSpacing(18)

        heading = QLabel("Application Settings")

        heading.setObjectName("pageTitle")

        description = QLabel(
            "Configure network monitoring preferences, "
            "security detection thresholds and local intelligence."
        )

        description.setObjectName("description")

        description.setWordWrap(True)

        layout.addWidget(heading)

        layout.addWidget(description)

        # Add configuration sections

        layout.addWidget(self.create_monitoring_section())

        layout.addWidget(self.create_icmp_section())

        layout.addWidget(self.create_port_scan_section())

        layout.addWidget(self.create_dns_section())

        layout.addWidget(self.create_ai_section())

        layout.addWidget(self.create_information_section())

        # Configuration buttons

        button_layout = QHBoxLayout()

        self.reload_button = QPushButton("Reload Settings")

        self.reload_button.clicked.connect(self.reload_settings)

        self.reset_button = QPushButton("Restore Defaults")

        self.reset_button.clicked.connect(self.restore_defaults)

        self.save_button = QPushButton("Save Settings")

        self.save_button.clicked.connect(self.save_configuration)

        button_layout.addWidget(self.reload_button)

        button_layout.addWidget(self.reset_button)

        button_layout.addStretch()

        button_layout.addWidget(self.save_button)

        layout.addLayout(button_layout)

        self.status_label = QLabel("Ready.")

        self.status_label.setWordWrap(True)

        self.status_label.setStyleSheet("color: #94A3B8;")

        layout.addWidget(self.status_label)

        layout.addStretch()

        scroll_area.setWidget(content)

        main_layout.addWidget(scroll_area)

    # Section 3: Configuration group styling

    def create_group(self, title):

        group = QGroupBox(title)

        group.setStyleSheet("""

            QGroupBox {

                background-color: #111827;

                border: 1px solid #334155;

                border-radius: 8px;

                margin-top: 14px;

                padding: 15px;

                font-size: 15px;

                font-weight: bold;

                color: #38BDF8;

            }

            QGroupBox::title {

                subcontrol-origin: margin;

                left: 12px;

                padding: 0 6px;

            }

            QLabel {

                color: #E2E8F0;

                font-size: 13px;

                font-weight: normal;

            }

            QSpinBox {

                background-color: #1E293B;

                color: #F8FAFC;

                border: 1px solid #475569;

                border-radius: 5px;

                padding: 7px;

                min-width: 110px;

            }

        """)

        return group

    # Section 4: Reusable numeric setting control

    def add_numeric_setting(self, layout, key, title, description, suffix=""):

        spinbox = QSpinBox()

        minimum, maximum = SETTING_RANGES[key]

        spinbox.setRange(minimum, maximum)

        if suffix:

            spinbox.setSuffix(suffix)

        self.setting_controls[key] = spinbox

        layout.addRow(QLabel(title), spinbox)

        explanation = QLabel(description)

        explanation.setWordWrap(True)

        explanation.setStyleSheet("color: #94A3B8; font-size: 12px;")

        layout.addRow(explanation)

    # Section 5: Network monitoring settings

    def create_monitoring_section(self):

        group = self.create_group("Network Monitoring")

        layout = QFormLayout(group)

        self.add_numeric_setting(
            layout,
            "capture_duration",
            "Default capture duration",
            "Default duration for new network monitoring sessions.",
            " sec",
        )

        return group

    # Section 6: ICMP detection settings

    def create_icmp_section(self):

        group = self.create_group("ICMP Traffic Detection")

        layout = QFormLayout(group)

        self.add_numeric_setting(
            layout,
            "icmp_threshold",
            "ICMP traffic threshold",
            "Generate an informational alert when the percentage "
            "of ICMP packets exceeds this threshold.",
            "%",
        )

        return group

    # Section 7: Port scan detection settings

    def create_port_scan_section(self):

        group = self.create_group("Port Scan Detection")

        layout = QFormLayout(group)

        self.add_numeric_setting(
            layout,
            "port_scan_threshold",
            "Unique destination ports",
            "Generate an alert when a source and destination pair "
            "reaches or exceeds this number of unique destination "
            "ports in a capture.",
            " ports",
        )

        return group

    # Section 8: DNS security settings

    def create_dns_section(self):

        group = self.create_group("DNS Security Detection")

        layout = QFormLayout(group)

        self.add_numeric_setting(
            layout,
            "dns_frequency_threshold",
            "DNS query frequency",
            "Generate an alert when queries for the same domain "
            "reach or exceed this threshold during a capture.",
            " queries",
        )

        self.add_numeric_setting(
            layout,
            "dns_length_threshold",
            "Maximum domain length",
            "Generate an alert when a domain name exceeds " "this character threshold.",
            " chars",
        )

        self.add_numeric_setting(
            layout,
            "dns_label_threshold",
            "Maximum DNS label count",
            "Generate an alert when a domain contains more "
            "labels than this threshold.",
            " labels",
        )

        return group

    # Section 9: Local AI configuration

    def create_ai_section(self):

        group = self.create_group("Local AI Intelligence")

        layout = QFormLayout(group)

        layout.addRow(QLabel("AI Model"), QLabel(MODEL_NAME))

        layout.addRow(QLabel("AI Engine"), QLabel("Ollama"))

        layout.addRow(QLabel("Processing Mode"), QLabel("Local Inference"))

        layout.addRow(QLabel("External API Required"), QLabel("No"))

        information = QLabel(
            "The local AI assistant interprets network statistics "
            "and security findings. AI-generated assessments "
            "should be independently verified."
        )

        information.setWordWrap(True)

        information.setStyleSheet("color: #94A3B8;")

        layout.addRow(information)

        return group

    # Section 10: Configuration information

    def create_information_section(self):

        group = self.create_group("Configuration Information")

        layout = QVBoxLayout(group)

        location_heading = QLabel("Configuration file:")

        location = QLabel(str(CONFIG_PATH))

        location.setWordWrap(True)

        location.setStyleSheet("color: #38BDF8;")

        information = QLabel(
            "Detection thresholds are experimental and may "
            "produce false positives or false negatives.\n\n"
            "Settings are stored locally. Saved detection "
            "thresholds apply to future monitoring sessions.\n\n"
            "Configuration changes do not modify previously "
            "generated security reports.\n\n"
            "Settings cannot be modified through the application "
            "while network monitoring is active."
        )

        information.setWordWrap(True)

        layout.addWidget(location_heading)

        layout.addWidget(location)

        layout.addWidget(information)

        return group

    # Section 11: Display saved configuration

    def display_settings(self, settings):

        for key, control in self.setting_controls.items():

            control.setValue(settings[key])

    # Section 12: Reload saved configuration

    def reload_settings(self):

        try:

            settings = load_settings()

            self.display_settings(settings)

            self.save_button.setEnabled(True)

            self.status_label.setText("Saved configuration loaded successfully.")

            self.status_label.setStyleSheet("color: #22C55E;")

        except Exception as error:

            self.save_button.setEnabled(False)

            self.status_label.setText(f"Configuration loading failed: {error}")

            self.status_label.setStyleSheet("color: #EF4444;")

            QMessageBox.warning(self, "Configuration Error", str(error))

    # Section 13: Collect configuration values

    def collect_settings(self):

        settings = {}

        for key, control in self.setting_controls.items():

            settings[key] = control.value()

        return settings

    # Section 14: Save configuration

    def save_configuration(self):

        try:

            settings = self.collect_settings()

            saved_settings = save_settings(settings)

            self.status_label.setText("Settings saved successfully.")

            self.status_label.setStyleSheet("color: #22C55E;")

            # Notify the main application

            self.settings_saved.emit(saved_settings)

            QMessageBox.information(
                self,
                "Settings Saved",
                "Application settings have been saved "
                "successfully.\n\n"
                "Updated detection thresholds will apply "
                "to future monitoring sessions.",
            )

        except Exception as error:

            self.status_label.setText(f"Failed to save settings: {error}")

            self.status_label.setStyleSheet("color: #EF4444;")

            QMessageBox.critical(self, "Save Error", str(error))

    # Section 15: Restore default configuration

    def restore_defaults(self):

        confirmation = QMessageBox.question(
            self,
            "Restore Default Settings",
            "Are you sure you want to restore all "
            "application settings to their default values?",
        )

        if confirmation != QMessageBox.StandardButton.Yes:

            return

        try:

            settings = reset_settings()

            self.display_settings(settings)

            self.save_button.setEnabled(True)

            self.status_label.setText("Default settings restored successfully.")

            self.status_label.setStyleSheet("color: #22C55E;")

            # Notify the main application

            self.settings_saved.emit(settings)

            QMessageBox.information(
                self,
                "Defaults Restored",
                "All application settings have been "
                "restored to their default values.",
            )

        except Exception as error:

            self.status_label.setText(f"Failed to restore defaults: {error}")

            self.status_label.setStyleSheet("color: #EF4444;")

            QMessageBox.critical(self, "Configuration Error", str(error))
