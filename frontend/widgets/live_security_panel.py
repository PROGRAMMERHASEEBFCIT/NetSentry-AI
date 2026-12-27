"""Live security intelligence dashboard widget."""

from PySide6.QtCore import Qt

from PySide6.QtGui import QColor

from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QVBoxLayout,
    QGridLayout,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QAbstractItemView
)

from core.events import NetworkEvent, EventType

from frontend.widgets.stat_card import StatCard


class LiveSecurityPanel(QWidget):

    MAX_VISIBLE_ALERTS = 100

    SEVERITY_COLORS = {
        "informational": "#38BDF8",
        "low": "#34D399",
        "medium": "#FBBF24",
        "high": "#FB923C",
        "critical": "#F87171"
    }

    def __init__(self, parent=None):

        super().__init__(parent)

        self._run_id = None

        self._visible_ids = set()

        self._build_interface()

    def _build_interface(self):

        layout = QVBoxLayout(self)

        layout.setContentsMargins(0, 10, 0, 10)

        layout.setSpacing(12)

        heading = QLabel("Live Security Intelligence")

        heading.setStyleSheet("""
            font-size: 22px;
            font-weight: bold;
            color: #38BDF8;
        """)

        layout.addWidget(heading)

        self.engine_status = QLabel(
            "Detection engine: IDLE"
        )

        self.engine_status.setWordWrap(True)

        layout.addWidget(self.engine_status)

        cards = QGridLayout()

        self.generated_card = StatCard(
            "FINDINGS GENERATED", "0"
        )

        self.persisted_card = StatCard(
            "ALERTS STORED", "0", "#FBBF24"
        )

        self.suppressed_card = StatCard(
            "DUPLICATES SUPPRESSED", "0", "#A78BFA"
        )

        self.windows_card = StatCard(
            "ANALYZED WINDOWS", "0", "#34D399"
        )

        self.failures_card = StatCard(
            "SECURITY FAILURES", "0", "#F87171"
        )

        self.rejections_card = StatCard(
            "MISSED NOTIFICATIONS", "0", "#FB923C"
        )

        cards.addWidget(self.generated_card, 0, 0)
        cards.addWidget(self.persisted_card, 0, 1)
        cards.addWidget(self.suppressed_card, 0, 2)

        cards.addWidget(self.windows_card, 1, 0)
        cards.addWidget(self.failures_card, 1, 1)
        cards.addWidget(self.rejections_card, 1, 2)

        layout.addLayout(cards)

        self.alert_table = QTableWidget(0, 7)

        self.alert_table.setHorizontalHeaderLabels([
            "Time (UTC)",
            "Severity",
            "Rule",
            "Finding",
            "Observed",
            "Threshold",
            "Alert ID"
        ])

        self.alert_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )

        self.alert_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.alert_table.setAlternatingRowColors(True)

        self.alert_table.setSortingEnabled(False)

        self.alert_table.setMinimumHeight(260)

        self.alert_table.verticalHeader().setVisible(False)

        header = self.alert_table.horizontalHeader()

        header.setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )

        header.setSectionResizeMode(
            3,
            QHeaderView.ResizeMode.Stretch
        )

        layout.addWidget(self.alert_table)

        self.notice = QLabel(
            "No security findings received."
        )

        self.notice.setWordWrap(True)

        layout.addWidget(self.notice)

        disclaimer = QLabel(
            "Security findings are threshold-based observations, "
            "not confirmed attacks. Hover over a finding "
            "to inspect its supporting evidence."
        )

        disclaimer.setWordWrap(True)

        disclaimer.setStyleSheet(
            "color: #94A3B8; font-size: 12px;"
        )

        layout.addWidget(disclaimer)

    def append_event(self, event):

        if not isinstance(event, NetworkEvent):

            raise TypeError("Invalid network event.")

        if event.event_type != EventType.SECURITY_ALERT:

            return False

        if event.run_id is None:

            raise ValueError("Missing alert run ID.")

        if (
            self._run_id is not None
            and event.run_id != self._run_id
        ):

            raise ValueError(
                "Alert belongs to another monitoring run."
            )

        payload = event.payload

        alert_id = payload["alert_id"]

        if type(alert_id) is not int or alert_id <= 0:

            raise ValueError("Invalid alert identifier.")

        if alert_id in self._visible_ids:

            return False

        severity = event.severity.value.lower()

        observed = payload["observed_value"]

        threshold = payload["threshold"]

        unit = payload["unit"]

        description = payload["description"]

        timestamp = payload["window_end"]

        evidence = (
            f"{description}\n\n"
            f"Window ended: {timestamp}\n"
            f"Source: {payload.get('source') or 'Aggregate'}\n"
            f"Destination: "
            f"{payload.get('destination') or 'Aggregate'}\n"
            f"Observed: {observed:g} {unit}\n"
            f"Threshold: {threshold:g} {unit}\n"
            f"Persistent alert ID: {alert_id}"
        )

        values = [
            timestamp[11:19],
            severity.upper(),
            payload["rule_id"],
            payload["title"],
            f"{observed:g} {unit}",
            f"{threshold:g} {unit}",
            str(alert_id)
        ]

        items = []

        for column, value in enumerate(values):

            item = QTableWidgetItem(str(value))

            item.setToolTip(evidence)

            if column == 1:

                item.setForeground(
                    QColor(
                        self.SEVERITY_COLORS.get(
                            severity,
                            "#CBD5E1"
                        )
                    )
                )

            if column == 6:

                item.setData(
                    Qt.ItemDataRole.UserRole,
                    alert_id
                )

            items.append(item)

        self.alert_table.insertRow(0)

        for column, item in enumerate(items):

            self.alert_table.setItem(
                0,
                column,
                item
            )

        self._run_id = event.run_id

        self._visible_ids.add(alert_id)

        if (
            self.alert_table.rowCount()
            > self.MAX_VISIBLE_ALERTS
        ):

            last = self.alert_table.rowCount() - 1

            old_item = self.alert_table.item(last, 6)

            old_id = old_item.data(
                Qt.ItemDataRole.UserRole
            )

            self._visible_ids.discard(old_id)

            self.alert_table.removeRow(last)

        self.notice.setText(
            f"Displaying {self.alert_table.rowCount()} "
            "recent security notifications."
        )

        return True

    def update_statistics(self, security, status):

        self.generated_card.set_value(
            str(security.get("generated", 0))
        )

        self.persisted_card.set_value(
            str(security.get("persisted", 0))
        )

        self.suppressed_card.set_value(
            str(security.get("suppressed", 0))
        )

        self.windows_card.set_value(
            str(security.get("analyzed_windows", 0))
        )

        self.failures_card.set_value(
            str(security.get("failures", 0))
        )

        self.rejections_card.set_value(
            str(security.get("event_rejections", 0))
        )

        engine_state = {
            "running": "ACTIVE",
            "starting": "STARTING",
            "stopping": "STOPPING",
            "stopped": "STOPPED",
            "failed": "FAILED",
            "idle": "IDLE"
        }.get(status, "UNKNOWN")

        self.engine_status.setText(
            f"Detection engine: {engine_state}"
        )

        rejected = security.get("event_rejections", 0)

        visible = self.alert_table.rowCount()

        if rejected:

            self.notice.setText(
                f"Displaying {visible} recent notifications. "
                f"{rejected} notifications were rejected; "
                "their alerts remain stored in the database."
            )

        elif visible:

            self.notice.setText(
                f"Displaying {visible} recent "
                "security notifications."
            )

        elif security.get("analyzed_windows", 0):

            self.notice.setText(
                "No security notifications received "
                "during this monitoring session."
            )

        else:

            self.notice.setText(
                "Waiting for security analysis."
            )

    def clear(self):

        self.alert_table.setRowCount(0)

        self._visible_ids.clear()

        self._run_id = None

        self.update_statistics({}, "idle")

        self.notice.setText(
            "No security findings received."
        )
