"""Regression tests for live security dashboard functionality."""

import os
import unittest

from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from core.events import (
    NetworkEvent,
    EventType,
    EventSeverity
)

from core.time_utils import utc_now

from frontend.widgets.live_security_panel import LiveSecurityPanel
from frontend.pages.live_monitoring import LiveMonitoringPage


APP = QApplication.instance() or QApplication([])


def make_alert(alert_id=1, run_id=1):

    return NetworkEvent.create(
        event_type=EventType.SECURITY_ALERT,
        source="synthetic_test",
        severity=EventSeverity.MEDIUM,
        run_id=run_id,
        payload={
            "alert_id": alert_id,
            "rule_id": "NS-003",
            "title": "Potential TCP port scanning",
            "description": "Synthetic regression finding.",
            "observed_value": 25,
            "threshold": 20,
            "unit": "distinct ports",
            "source": "192.0.2.10",
            "destination": "192.0.2.20",
            "window_end": utc_now()
        }
    )


class SecurityPanelTests(unittest.TestCase):

    def setUp(self):

        self.panel = LiveSecurityPanel()

    def tearDown(self):

        self.panel.close()
        self.panel.deleteLater()

        APP.processEvents()

    def test_initial_empty_table(self):

        self.assertEqual(
            self.panel.alert_table.rowCount(),
            0
        )

    def test_initial_engine_status(self):

        self.assertEqual(
            self.panel.engine_status.text(),
            "Detection engine: IDLE"
        )

    def test_alert_display(self):

        self.assertTrue(
            self.panel.append_event(make_alert())
        )

        self.assertEqual(
            self.panel.alert_table.rowCount(),
            1
        )

    def test_severity_display(self):

        self.panel.append_event(make_alert())

        self.assertEqual(
            self.panel.alert_table.item(0, 1).text(),
            "MEDIUM"
        )

    def test_rule_display(self):

        self.panel.append_event(make_alert())

        self.assertEqual(
            self.panel.alert_table.item(0, 2).text(),
            "NS-003"
        )

    def test_observed_value(self):

        self.panel.append_event(make_alert())

        self.assertEqual(
            self.panel.alert_table.item(0, 4).text(),
            "25 distinct ports"
        )

    def test_threshold_display(self):

        self.panel.append_event(make_alert())

        self.assertEqual(
            self.panel.alert_table.item(0, 5).text(),
            "20 distinct ports"
        )

    def test_evidence_tooltip(self):

        self.panel.append_event(make_alert())

        tooltip = self.panel.alert_table.item(
            0, 3
        ).toolTip()

        self.assertIn("192.0.2.10", tooltip)
        self.assertIn("192.0.2.20", tooltip)
        self.assertIn("Synthetic regression finding", tooltip)

    def test_duplicate_alert(self):

        self.panel.append_event(make_alert())

        self.assertFalse(
            self.panel.append_event(make_alert())
        )

        self.assertEqual(
            self.panel.alert_table.rowCount(),
            1
        )

    def test_cross_session_protection(self):

        self.panel.append_event(make_alert())

        with self.assertRaises(ValueError):

            self.panel.append_event(
                make_alert(2, run_id=2)
            )

    def test_invalid_event(self):

        with self.assertRaises(TypeError):

            self.panel.append_event("invalid")

    def test_invalid_alert_id(self):

        with self.assertRaises(ValueError):

            self.panel.append_event(
                make_alert(alert_id=0)
            )

    def test_non_security_event_ignored(self):

        event = NetworkEvent.create(
            event_type=EventType.TRAFFIC_METRIC,
            source="synthetic_test",
            run_id=1,
            payload={}
        )

        self.assertFalse(
            self.panel.append_event(event)
        )

    def test_bounded_history(self):

        for index in range(1, 151):

            self.panel.append_event(
                make_alert(index)
            )

        self.assertEqual(
            self.panel.alert_table.rowCount(),
            100
        )

        self.assertEqual(
            len(self.panel._visible_ids),
            100
        )

        self.assertNotIn(
            1,
            self.panel._visible_ids
        )

    def test_latest_alert_first(self):

        self.panel.append_event(make_alert(1))
        self.panel.append_event(make_alert(2))

        self.assertEqual(
            self.panel.alert_table.item(0, 6).text(),
            "2"
        )

    def test_statistics_update(self):

        self.panel.update_statistics(
            {
                "generated": 20,
                "persisted": 5,
                "suppressed": 15,
                "analyzed_windows": 30,
                "failures": 2,
                "event_rejections": 1
            },
            "running"
        )

        expected = [
            (self.panel.generated_card, "20"),
            (self.panel.persisted_card, "5"),
            (self.panel.suppressed_card, "15"),
            (self.panel.windows_card, "30"),
            (self.panel.failures_card, "2"),
            (self.panel.rejections_card, "1")
        ]

        for card, value in expected:

            self.assertEqual(
                card.value_label.text(),
                value
            )

    def test_notification_rejection_warning(self):

        self.panel.update_statistics(
            {"event_rejections": 3},
            "running"
        )

        self.assertIn(
            "3 notifications",
            self.panel.notice.text()
        )

        self.assertIn(
            "database",
            self.panel.notice.text()
        )

    def test_engine_status_transitions(self):

        states = {
            "idle": "IDLE",
            "starting": "STARTING",
            "running": "ACTIVE",
            "stopping": "STOPPING",
            "stopped": "STOPPED",
            "failed": "FAILED"
        }

        for status, expected in states.items():

            with self.subTest(status=status):

                self.panel.update_statistics(
                    {},
                    status
                )

                self.assertEqual(
                    self.panel.engine_status.text(),
                    f"Detection engine: {expected}"
                )

    def test_clear_panel(self):

        self.panel.append_event(make_alert())

        self.panel.update_statistics(
            {
                "generated": 10,
                "persisted": 1
            },
            "stopped"
        )

        self.panel.clear()

        self.assertEqual(
            self.panel.alert_table.rowCount(),
            0
        )

        self.assertEqual(
            self.panel.generated_card.value_label.text(),
            "0"
        )

        self.assertFalse(self.panel._visible_ids)
        self.assertIsNone(self.panel._run_id)

    def test_new_session_after_clear(self):

        self.panel.append_event(
            make_alert(1, run_id=1)
        )

        self.panel.clear()

        self.assertTrue(
            self.panel.append_event(
                make_alert(2, run_id=2)
            )
        )


class DashboardControlTests(unittest.TestCase):

    def setUp(self):

        self.discovery = patch(
            "frontend.pages.live_monitoring.get_active_interfaces",
            return_value=[
                {"name": "eth-test", "state": "UP"}
            ]
        )

        self.discovery.start()

        self.addCleanup(self.discovery.stop)

        self.page = LiveMonitoringPage()

    def tearDown(self):

        self.page.close()
        self.page.deleteLater()

        APP.processEvents()

    def test_refresh_button_label(self):

        self.assertEqual(
            self.page.refresh_button.text(),
            "Refresh Interfaces"
        )

    def test_clear_button_available(self):

        self.assertTrue(
            self.page.clear_button.isEnabled()
        )

    def test_refresh_preserves_statistics(self):

        self.page.packet_card.set_value("500")

        self.page.security_panel.append_event(
            make_alert()
        )

        self.page.refresh_button.click()

        self.assertEqual(
            self.page.packet_card.value_label.text(),
            "500"
        )

        self.assertEqual(
            self.page.security_panel.alert_table.rowCount(),
            1
        )

    def test_clear_resets_traffic_statistics(self):

        self.page.packet_card.set_value("500")
        self.page.traffic_card.set_value("25 MB")

        self.page.clear_button.click()

        self.assertEqual(
            self.page.packet_card.value_label.text(),
            "0"
        )

        self.assertEqual(
            self.page.traffic_card.value_label.text(),
            "0 MB"
        )

    def test_clear_resets_duration(self):

        self.page.duration_card.set_value("00:05:00")

        self.page.clear_dashboard()

        self.assertEqual(
            self.page.duration_card.value_label.text(),
            "00:00:00"
        )

    def test_clear_resets_monitoring_status(self):

        self.page.state_card.set_value("STOPPED")

        self.page.clear_dashboard()

        self.assertEqual(
            self.page.state_card.value_label.text(),
            "IDLE"
        )

    def test_clear_resets_security_panel(self):

        self.page.security_panel.append_event(
            make_alert()
        )

        self.page.security_panel.update_statistics(
            {"persisted": 1},
            "stopped"
        )

        self.page.clear_dashboard()

        self.assertEqual(
            self.page.security_panel.alert_table.rowCount(),
            0
        )

        self.assertEqual(
            self.page.security_panel.persisted_card.value_label.text(),
            "0"
        )

        self.assertEqual(
            self.page.security_panel.engine_status.text(),
            "Detection engine: IDLE"
        )

    def test_clear_resets_both_charts(self):

        self.page.packet_chart.update_series(
            [1, 2],
            [100, 200]
        )

        self.page.bandwidth_chart.update_series(
            [1, 2],
            [2, 4]
        )

        self.page.clear_dashboard()

        for chart in (
            self.page.packet_chart,
            self.page.bandwidth_chart
        ):

            x, y = chart.curve.getData()

            self.assertTrue(
                x is None or len(x) == 0
            )

            self.assertTrue(
                y is None or len(y) == 0
            )

    def test_active_monitoring_disables_clear(self):

        with patch.object(
            self.page,
            "is_active",
            return_value=True
        ):

            self.page.update_controls()

            self.assertFalse(
                self.page.clear_button.isEnabled()
            )

    def test_active_monitoring_reset_protection(self):

        self.page.packet_card.set_value("500")

        with patch.object(
            self.page,
            "is_active",
            return_value=True
        ):

            self.page.clear_dashboard()

        self.assertEqual(
            self.page.packet_card.value_label.text(),
            "500"
        )

    def test_clear_button_restored(self):

        with patch.object(
            self.page,
            "is_active",
            return_value=True
        ):

            self.page.update_controls()

        self.page.update_controls()

        self.assertTrue(
            self.page.clear_button.isEnabled()
        )

    def test_new_session_reset(self):

        self.page.security_panel.append_event(
            make_alert()
        )

        self.page.reset_dashboard()

        self.assertEqual(
            self.page.security_panel.alert_table.rowCount(),
            0
        )

        self.assertEqual(
            self.page.security_panel.engine_status.text(),
            "Detection engine: STARTING"
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
