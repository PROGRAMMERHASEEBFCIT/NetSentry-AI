import os
import unittest

from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from frontend.models.monitoring_history import MonitoringHistory
from frontend.widgets.live_traffic_chart import LiveTrafficChart
from frontend.pages.live_monitoring import LiveMonitoringPage
from frontend.main_window import MainWindow


APP = QApplication.instance() or QApplication([])


class MonitoringHistoryTests(unittest.TestCase):

    def test_initial_history(self):

        history = MonitoringHistory()

        self.assertIsNone(history.latest())

    def test_default_capacity(self):

        history = MonitoringHistory()

        self.assertEqual(
            history.statistics()["capacity"],
            120
        )

    def test_custom_capacity(self):

        history = MonitoringHistory(capacity=10)

        self.assertEqual(
            history.statistics()["capacity"],
            10
        )

    def test_invalid_capacity(self):

        with self.assertRaises(ValueError):

            MonitoringHistory(capacity=0)

    def test_empty_packet_series(self):

        history = MonitoringHistory()

        self.assertEqual(
            history.packet_series(),
            ([], [])
        )

    def test_empty_bandwidth_series(self):

        history = MonitoringHistory()

        self.assertEqual(
            history.bandwidth_series(),
            ([], [])
        )

    def test_history_reset(self):

        history = MonitoringHistory()

        history.clear()

        stats = history.statistics()

        self.assertEqual(stats["stored_points"], 0)
        self.assertEqual(stats["total_packets"], 0)
        self.assertEqual(stats["total_bytes"], 0)


class LiveTrafficChartTests(unittest.TestCase):

    def setUp(self):

        self.chart = LiveTrafficChart(
            title="Test Chart",
            y_label="Packet Rate",
            units="PPS"
        )

    def tearDown(self):

        self.chart.close()
        self.chart.deleteLater()

        APP.processEvents()

    def test_chart_initialization(self):

        self.assertIsNotNone(self.chart.curve)

    def test_chart_data(self):

        self.chart.update_series(
            [1, 2, 3],
            [10, 20, 30]
        )

        x, y = self.chart.curve.getData()

        self.assertEqual(list(x), [1, 2, 3])
        self.assertEqual(list(y), [10, 20, 30])

    def test_curve_reuse(self):

        original_curve = self.chart.curve

        self.chart.update_series(
            [1, 2],
            [50, 100]
        )

        self.assertIs(
            self.chart.curve,
            original_curve
        )

    def test_invalid_series(self):

        with self.assertRaises(ValueError):

            self.chart.update_series(
                [1, 2],
                [10]
            )

    def test_zero_values(self):

        self.chart.update_series(
            [1, 2],
            [0, 0]
        )

        _, y = self.chart.curve.getData()

        self.assertEqual(list(y), [0, 0])

    def test_chart_reset(self):

        self.chart.update_series(
            [1, 2],
            [10, 20]
        )

        self.chart.clear()

        x, y = self.chart.curve.getData()

        self.assertTrue(x is None or len(x) == 0)
        self.assertTrue(y is None or len(y) == 0)


class LiveDashboardTests(unittest.TestCase):

    def setUp(self):

        with patch(
            "frontend.pages.live_monitoring.get_active_interfaces",
            return_value=[
                {"name": "eth-test", "state": "UP"}
            ]
        ):

            self.page = LiveMonitoringPage()

    def tearDown(self):

        self.page.close()
        self.page.deleteLater()

        APP.processEvents()

    def test_initial_inactive_state(self):

        self.assertFalse(self.page.is_active())
        self.assertIsNone(self.page.worker)

    def test_interface_discovery(self):

        self.assertEqual(
            self.page.interface_selector.count(),
            1
        )

    def test_start_button_available(self):

        self.assertTrue(
            self.page.start_button.isEnabled()
        )

    def test_stop_button_disabled(self):

        self.assertFalse(
            self.page.stop_button.isEnabled()
        )

    def test_external_blocking(self):

        self.page.set_external_blocked(True)

        self.assertFalse(
            self.page.start_button.isEnabled()
        )

    def test_external_block_release(self):

        self.page.set_external_blocked(True)
        self.page.set_external_blocked(False)

        self.assertTrue(
            self.page.start_button.isEnabled()
        )

    def test_dashboard_reset(self):

        self.page.reset_dashboard()

        self.assertEqual(
            self.page.packet_card.value_label.text(),
            "0"
        )

        self.assertIsNone(
            self.page.history.latest()
        )

    def test_no_automatic_monitoring(self):

        self.assertFalse(
            self.page.timer.isActive()
        )

        self.assertIsNone(self.page.worker)


class MainWindowIntegrationTests(unittest.TestCase):

    def setUp(self):

        self.window = MainWindow()

    def tearDown(self):

        self.window.close()
        self.window.deleteLater()

        APP.processEvents()

    def test_eight_application_pages(self):

        self.assertEqual(
            self.window.pages.count(),
            8
        )

    def test_eight_navigation_buttons(self):

        self.assertEqual(
            len(self.window.navigation_group.buttons()),
            8
        )

    def test_live_page_registration(self):

        self.assertIs(
            self.window.pages.widget(7),
            self.window.live_monitoring_page
        )

    def test_navigation(self):

        for index in range(8):

            self.window.change_page(index)

            self.assertEqual(
                self.window.pages.currentIndex(),
                index
            )

    def test_fixed_panel_hidden(self):

        self.window.change_page(7)

        self.assertTrue(
            self.window.monitoring_panel.isHidden()
        )

    def test_fixed_panel_restored(self):

        self.window.change_page(7)
        self.window.change_page(0)

        self.assertFalse(
            self.window.monitoring_panel.isHidden()
        )

    def test_capture_conflict_protection(self):

        self.window.set_monitoring_state(True)

        self.assertFalse(
            self.window.start_button.isEnabled()
        )

        self.assertFalse(
            self.window.live_monitoring_page.start_button.isEnabled()
        )

    def test_control_restoration(self):

        self.window.set_monitoring_state(True)
        self.window.set_monitoring_state(False)

        self.assertTrue(
            self.window.ai_page.isEnabled()
        )

        self.assertTrue(
            self.window.settings_page.isEnabled()
        )

        self.assertFalse(
            self.window.live_monitoring_page.externally_blocked
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
