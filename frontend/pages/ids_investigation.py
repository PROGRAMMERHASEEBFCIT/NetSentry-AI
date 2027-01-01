"""Graphical workspace for offline IDS investigation."""

from pathlib import Path

from ids.suricata_environment import (
    SuricataEnvironmentDetector
)

from PySide6.QtCore import Signal, Qt

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QScrollArea,
    QComboBox,
    QFileDialog,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar
)

from frontend.workers.ids_worker import IDSWorker

from frontend.widgets.ids_severity_panel import (
    IDSSeverityPanel
)

from database.ids_alert_repository import (
    get_alert_statistics,
    get_recent_alerts,
    get_alert
)

from frontend.widgets.ids_alert_inspector import (
    IDSAlertInspector
)

from frontend.widgets.ids_alert_table import (
    IDSAlertTable
)

from frontend.widgets.ids_filters import (
    IDSFilters
)

from database.ids_execution_repository import (
    get_recent_executions,
    get_execution
)


class IDSInvestigationPage(QWidget):

    active_changed = Signal(bool)

    HISTORY_LIMIT = 100

    def __init__(self, can_start=None):

        super().__init__()

        self._worker = None
        self._external_blocked = False
        self._can_start = can_start
        self.executions = []
        self._engine_ready = False

        self.setup_interface()
        self.refresh_engine_status()
        self.refresh_history()

    def setup_interface(self):

        main_layout = QVBoxLayout(self)

        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)

        content = QWidget()

        self.content_layout = QVBoxLayout(content)

        self.content_layout.setContentsMargins(
            25, 20, 25, 20
        )

        self.content_layout.setSpacing(15)

        title = QLabel("IDS Investigation")

        title.setObjectName("pageTitle")

        self.content_layout.addWidget(title)

        description = QLabel(
            "Analyze authorized network captures using "
            "Suricata and investigate persistent "
            "security intelligence."
        )

        description.setObjectName("description")
        description.setWordWrap(True)

        self.content_layout.addWidget(description)

        engine_layout = QHBoxLayout()

        self.engine_status = QLabel(
            "Checking Suricata availability..."
        )

        self.engine_status.setTextFormat(
            Qt.TextFormat.PlainText
        )

        self.engine_status.setWordWrap(True)

        self.engine_refresh_button = QPushButton(
            "Check Engine"
        )

        self.engine_refresh_button.clicked.connect(
            self.refresh_engine_status
        )

        engine_layout.addWidget(self.engine_status, 1)
        engine_layout.addWidget(self.engine_refresh_button)

        self.content_layout.addLayout(engine_layout)

        # Offline analysis controls

        capture_layout = QHBoxLayout()

        self.capture_input = QLineEdit()

        self.capture_input.setReadOnly(True)

        self.capture_input.setPlaceholderText(
            "Select a PCAP or PCAPNG capture"
        )

        self.browse_button = QPushButton(
            "Browse Capture"
        )

        self.browse_button.clicked.connect(
            self.select_capture
        )

        self.start_button = QPushButton(
            "Start IDS Analysis"
        )

        self.start_button.clicked.connect(
            self.start_analysis
        )

        capture_layout.addWidget(
            self.capture_input, 1
        )

        capture_layout.addWidget(self.browse_button)
        capture_layout.addWidget(self.start_button)

        self.content_layout.addLayout(capture_layout)

        self.progress_bar = QProgressBar()

        self.progress_bar.setRange(0, 0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.hide()

        self.content_layout.addWidget(
            self.progress_bar
        )

        self.analysis_status = QLabel(
            "Ready for offline IDS analysis."
        )

        self.analysis_status.setTextFormat(
            Qt.TextFormat.PlainText
        )

        self.analysis_status.setWordWrap(True)

        self.content_layout.addWidget(
            self.analysis_status
        )

        # Security severity dashboard

        severity_title = QLabel(
            "Security Intelligence Overview"
        )

        severity_title.setObjectName("description")

        self.content_layout.addWidget(severity_title)

        self.severity_scope = QLabel(
            "Statistics for all executions"
        )

        self.severity_scope.setWordWrap(True)

        self.content_layout.addWidget(
            self.severity_scope
        )

        self.severity_panel = IDSSeverityPanel()

        self.content_layout.addWidget(
            self.severity_panel
        )

        # Historical execution controls

        history_title = QLabel(
            "IDS Execution History"
        )

        history_title.setObjectName("description")

        self.content_layout.addWidget(history_title)

        history_layout = QHBoxLayout()

        self.execution_selector = QComboBox()

        self.execution_selector.currentIndexChanged.connect(
            self.show_execution_details
        )

        self.refresh_button = QPushButton(
            "Refresh History"
        )

        self.refresh_button.clicked.connect(
            lambda checked=False: self.refresh_history()
        )

        history_layout.addWidget(
            self.execution_selector, 1
        )

        history_layout.addWidget(
            self.refresh_button
        )

        self.content_layout.addLayout(history_layout)

        self.history_status = QLabel(
            "Loading execution history..."
        )

        self.history_status.setTextFormat(
            Qt.TextFormat.PlainText
        )

        self.history_status.setWordWrap(True)

        self.content_layout.addWidget(
            self.history_status
        )

        self.execution_details = QPlainTextEdit()

        self.execution_details.setReadOnly(True)
        self.execution_details.setMinimumHeight(220)

        self.content_layout.addWidget(
            self.execution_details
        )

        # Historical security alert investigation

        alerts_title = QLabel(
            "Historical IDS Security Alerts"
        )

        alerts_title.setObjectName("description")

        self.content_layout.addWidget(
            alerts_title
        )

        self.filters = IDSFilters()

        self.filters.filters_changed.connect(
            self.refresh_alerts
        )

        self.content_layout.addWidget(
            self.filters
        )

        self.alert_status = QLabel(
            "Loading security alerts..."
        )

        self.alert_status.setTextFormat(
            Qt.TextFormat.PlainText
        )

        self.alert_status.setWordWrap(True)

        self.content_layout.addWidget(
            self.alert_status
        )

        self.alert_table = IDSAlertTable()

        self.content_layout.addWidget(
            self.alert_table
        )

        self.alert_inspector = IDSAlertInspector()

        self.content_layout.addWidget(
            self.alert_inspector
        )

        self.alert_table.alert_selected.connect(
            self.inspect_alert
        )

        self.content_layout.addStretch()

        scroll_area.setWidget(content)

        main_layout.addWidget(scroll_area)

        self.update_controls()

    def refresh_engine_status(self):

        if self.is_active():
            return

        try:

            environment = (
                SuricataEnvironmentDetector().detect()
            )

            self._engine_ready = environment.ready

            if environment.ready:

                self.engine_status.setText(
                    f"Suricata {environment.version} | "
                    "Engine and rules available"
                )

                self.engine_status.setStyleSheet(
                    "color: #34D399; font-weight: bold;"
                )

            else:

                self.engine_status.setText(
                    "Suricata unavailable or "
                    "configuration incomplete."
                )

                self.engine_status.setStyleSheet(
                    "color: #FBBF24;"
                )

        except Exception:

            self._engine_ready = False

            self.engine_status.setText(
                "Suricata environment check failed."
            )

            self.engine_status.setStyleSheet(
                "color: #F87171;"
            )

        self.update_controls()

    def select_capture(self):

        if self.is_active():
            return

        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Network Capture",
            "",
            "Network Captures (*.pcap *.pcapng)"
        )

        if path:

            self.capture_input.setText(path)

            self.update_controls()

    def is_active(self):

        return self._worker is not None

    def set_external_blocked(self, blocked):

        self._external_blocked = bool(blocked)

        self.update_controls()

    def update_controls(self):

        active = self.is_active()

        blocked = active or self._external_blocked

        self.browse_button.setEnabled(not blocked)

        self.start_button.setEnabled(
            not blocked
            and self._engine_ready
            and bool(self.capture_input.text())
        )

        self.refresh_button.setEnabled(not active)

        self.engine_refresh_button.setEnabled(not blocked)

        self.execution_selector.setEnabled(
            not active
        )

        self.progress_bar.setVisible(active)

        self.filters.setEnabled(not active)

    def start_analysis(self):

        if self.is_active():
            return

        if not self._engine_ready:

            self.analysis_status.setText(
                "Suricata engine is not ready."
            )

            return

        if self._external_blocked:

            self.analysis_status.setText(
                "Another application operation is active."
            )

            return

        if (
            self._can_start is not None
            and not self._can_start()
        ):

            self.analysis_status.setText(
                "IDS analysis is currently unavailable."
            )

            return

        capture_path = self.capture_input.text()

        if not capture_path:

            self.analysis_status.setText(
                "Select a network capture first."
            )

            return

        capture = Path(capture_path)

        if (
            capture.suffix.lower()
            not in {".pcap", ".pcapng"}
            or not capture.is_file()
        ):

            self.analysis_status.setText(
                "Select a valid network capture."
            )

            return

        self._worker = IDSWorker(
            str(capture),
            parent=self
        )

        self._worker.progress_updated.connect(
            self.analysis_status.setText
        )

        self._worker.analysis_completed.connect(
            self.analysis_completed
        )

        self._worker.error_occurred.connect(
            self.analysis_failed
        )

        self._worker.finished.connect(
            self.finish_analysis
        )

        self.update_controls()

        self.active_changed.emit(True)

        self._worker.start()

    def analysis_completed(self, result):

        self.analysis_status.setText(
            f"IDS execution {result['execution_id']} "
            f"completed. "
            f"{result['stored_alerts']} alerts stored."
        )

        self.refresh_history(
            preferred_id=result["execution_id"]
        )

    def analysis_failed(self, message):

        self.analysis_status.setText(
            f"IDS analysis failed: {message}"
        )

    def finish_analysis(self):

        if self._worker is not None:

            self._worker.deleteLater()

            self._worker = None

        self.update_controls()

        self.active_changed.emit(False)

    def selected_execution_id(self):

        return self.execution_selector.currentData()

    def refresh_history(self, preferred_id=None):

        previous_id = self.selected_execution_id()

        target_id = (
            preferred_id
            if preferred_id is not None
            else previous_id
        )

        self.execution_selector.blockSignals(True)

        try:

            self.executions = get_recent_executions(
                limit=self.HISTORY_LIMIT
            )

            self.execution_selector.clear()

            self.execution_selector.addItem(
                "All executions",
                None
            )

            for execution in self.executions:

                execution_id = execution[
                    "execution_id"
                ]

                completed = execution[
                    "completed_at"
                ]

                alerts = execution["total_alerts"]

                self.execution_selector.addItem(
                    f"Execution {execution_id} | "
                    f"{completed} | {alerts} alerts",
                    execution_id
                )

            index = self.execution_selector.findData(
                target_id
            )

            self.execution_selector.setCurrentIndex(
                max(index, 0)
            )

            if not self.executions:

                self.history_status.setText(
                    "No completed IDS executions."
                )

            else:

                self.history_status.setText(
                    f"Loaded {len(self.executions)} "
                    f"recent executions "
                    f"(maximum {self.HISTORY_LIMIT})."
                )

        except Exception as error:

            self.executions = []

            self.execution_selector.clear()

            self.execution_selector.addItem(
                "All executions",
                None
            )

            self.history_status.setText(
                f"History loading failed: "
                f"{type(error).__name__}"
            )

        finally:

            self.execution_selector.blockSignals(
                False
            )

        self.show_execution_details()

    def refresh_severity_statistics(self):

        execution_id = self.selected_execution_id()

        if execution_id is None:

            self.severity_scope.setText(
                "Statistics for all executions"
            )

        else:

            self.severity_scope.setText(
                f"Statistics for execution {execution_id}"
            )

        try:

            statistics = get_alert_statistics(
                execution_id=execution_id
            )

            self.severity_panel.update_statistics(
                statistics
            )

        except Exception as error:

            self.severity_panel.show_unavailable()

            self.severity_scope.setText(
                f"Statistics unavailable: "
                f"{type(error).__name__}"
            )

    def inspect_alert(self, alert_id):

        if alert_id is None:

            self.alert_inspector.clear_alert()

            return

        try:

            alert = get_alert(alert_id)

            if alert is None:

                self.alert_inspector.show_unavailable()

                return

            if alert.get("alert_id") != alert_id:

                raise ValueError(
                    "Alert identity mismatch."
                )

            execution_id = self.selected_execution_id()

            if (
                execution_id is not None
                and alert.get("execution_id") != execution_id
            ):

                raise ValueError(
                    "Alert execution mismatch."
                )

            self.alert_inspector.show_alert(alert)

        except Exception:

            self.alert_inspector.show_unavailable()

    def refresh_alerts(self):

        execution_id = self.selected_execution_id()

        try:

            parameters = (
                self.filters.query_parameters()
            )

            alerts = get_recent_alerts(
                execution_id=execution_id,
                **parameters
            )

            self.alert_table.set_alerts(alerts)

            if not alerts:

                self.alert_status.setText(
                    "No matching IDS alerts available "
                    "for the selected scope."
                )

            else:

                self.alert_status.setText(
                    f"Showing {len(alerts)} recent alerts "
                    f"(maximum {parameters['limit']})."
                )

        except Exception as error:

            self.alert_table.clear_alerts()

            self.alert_status.setText(
                f"Alert retrieval failed: "
                f"{type(error).__name__}"
            )

    def show_execution_details(self, index=None):

        self.refresh_severity_statistics()

        self.refresh_alerts()

        execution_id = self.selected_execution_id()

        if execution_id is None:

            self.execution_details.setPlainText(
                "Select an individual execution "
                "to inspect its evidence metadata."
            )

            return

        try:

            execution = get_execution(execution_id)

            if execution is None:

                self.execution_details.setPlainText(
                    "Execution record unavailable."
                )

                return

            fields = [
                ("Execution ID", "execution_id"),
                ("Engine", "engine"),
                ("Engine version", "engine_version"),
                ("Import started (UTC)", "started_at"),
                ("Import completed (UTC)", "completed_at"),
                ("Status", "status"),
                ("Evidence ID", "evidence_id"),
                ("Evidence SHA-256", "evidence_hash"),
                ("Evidence bytes", "evidence_bytes"),
                ("Total events", "total_events"),
                ("Malformed events", "malformed_events"),
                ("Candidate alerts", "candidate_alerts"),
                ("Stored alerts", "total_alerts"),
                ("Rejected alerts", "rejected_alerts"),
                ("Duplicate alerts", "duplicate_alerts")
            ]

            lines = [
                f"{label}: {execution.get(key, 'Unavailable')}"
                for label, key in fields
            ]

            self.execution_details.setPlainText(
                "\n".join(lines)
            )

        except Exception as error:

            self.execution_details.setPlainText(
                f"Execution retrieval failed: "
                f"{type(error).__name__}"
            )
