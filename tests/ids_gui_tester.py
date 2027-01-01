"""Regression tests for the IDS investigation workspace."""

import os
import unittest

from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from frontend.widgets.ids_filters import IDSFilters
from frontend.widgets.ids_alert_table import IDSAlertTable
from frontend.widgets.ids_alert_inspector import IDSAlertInspector
from frontend.widgets.ids_severity_panel import IDSSeverityPanel
from frontend.pages.ids_investigation import IDSInvestigationPage


class IDSGUITests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.app = (
            QApplication.instance()
            or QApplication([])
        )

    def widget(self, widget_class):

        instance = widget_class()

        self.addCleanup(instance.deleteLater)

        return instance

    def sample_alert(self):

        return {
            "alert_id": 1,
            "execution_id": 10,
            "signature": "Controlled detection",
            "signature_id": 1000001,
            "severity": "low",
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.20",
            "protocol": "ICMP",
            "evidence_id": "test-evidence",
            "line_number": 1
        }

    def test_default_filters(self):

        filters = self.widget(IDSFilters)

        self.assertEqual(
            filters.query_parameters(),
            {
                "severity": None,
                "endpoint": None,
                "limit": 500
            }
        )

    def test_ipv4_filter(self):

        filters = self.widget(IDSFilters)

        filters.endpoint_input.setText("192.0.2.10")

        self.assertTrue(filters.apply_filters())

        self.assertEqual(
            filters.query_parameters()["endpoint"],
            "192.0.2.10"
        )

    def test_ipv6_normalization(self):

        filters = self.widget(IDSFilters)

        filters.endpoint_input.setText("2001:0db8::1")

        self.assertTrue(filters.apply_filters())

        self.assertEqual(
            filters.query_parameters()["endpoint"],
            "2001:db8::1"
        )

    def test_invalid_endpoint(self):

        filters = self.widget(IDSFilters)

        filters.endpoint_input.setText("999.999.999.999")

        self.assertFalse(filters.apply_filters())

    def test_invalid_filter_preserves_state(self):

        filters = self.widget(IDSFilters)

        filters.endpoint_input.setText("192.0.2.10")
        filters.apply_filters()

        previous = filters.query_parameters()

        filters.endpoint_input.setText("invalid")

        self.assertFalse(filters.apply_filters())

        self.assertEqual(
            filters.query_parameters(),
            previous
        )

    def test_severity_filter(self):

        filters = self.widget(IDSFilters)

        filters.severity_selector.setCurrentIndex(
            filters.severity_selector.findData("high")
        )

        filters.apply_filters()

        self.assertEqual(
            filters.query_parameters()["severity"],
            "high"
        )

    def test_filter_reset(self):

        filters = self.widget(IDSFilters)

        filters.endpoint_input.setText("192.0.2.10")
        filters.apply_filters()
        filters.reset_filters()

        self.assertIsNone(
            filters.query_parameters()["endpoint"]
        )

    def test_table_columns(self):

        table = self.widget(IDSAlertTable)

        self.assertEqual(table.columnCount(), 9)

    def test_table_population(self):

        table = self.widget(IDSAlertTable)

        table.set_alerts([self.sample_alert()])

        self.assertEqual(table.rowCount(), 1)

    def test_table_selection(self):

        table = self.widget(IDSAlertTable)

        table.set_alerts([self.sample_alert()])
        table.selectRow(0)

        self.assertEqual(table.selected_alert_id(), 1)

    def test_duplicate_alert_rejection(self):

        table = self.widget(IDSAlertTable)

        alert = self.sample_alert()

        with self.assertRaises(ValueError):

            table.set_alerts([alert, alert])

    def test_table_resource_limit(self):

        table = self.widget(IDSAlertTable)

        alerts = [
            {"alert_id": index + 1}
            for index in range(1001)
        ]

        with self.assertRaises(ValueError):

            table.set_alerts(alerts)

    def test_table_reset(self):

        table = self.widget(IDSAlertTable)

        table.set_alerts([self.sample_alert()])
        table.clear_alerts()

        self.assertEqual(table.rowCount(), 0)

    def test_tooltip_escaping(self):

        table = self.widget(IDSAlertTable)

        alert = self.sample_alert()
        alert["signature"] = "<b>Untrusted</b>"

        table.set_alerts([alert])

        tooltip = table.item(0, 3).toolTip()

        self.assertIn("&lt;b&gt;", tooltip)

        self.assertNotIn("<b>Untrusted</b>", tooltip)

    def test_inspector_read_only(self):

        inspector = self.widget(IDSAlertInspector)

        self.assertTrue(
            inspector.details_box.isReadOnly()
        )

    def test_inspector_identity(self):

        inspector = self.widget(IDSAlertInspector)

        inspector.show_alert(self.sample_alert())

        self.assertEqual(
            inspector.selected_alert_id(),
            1
        )

    def test_inspector_evidence(self):

        inspector = self.widget(IDSAlertInspector)

        inspector.show_alert(self.sample_alert())

        self.assertIn(
            "test-evidence",
            inspector.details_box.toPlainText()
        )

    def test_inspector_missing_metadata(self):

        inspector = self.widget(IDSAlertInspector)

        inspector.show_alert(self.sample_alert())

        self.assertIn(
            "Source port: Unavailable",
            inspector.details_box.toPlainText()
        )

    def test_inspector_invalid_identifier(self):

        inspector = self.widget(IDSAlertInspector)

        with self.assertRaises(ValueError):

            inspector.show_alert({"alert_id": -1})

    def test_inspector_reset(self):

        inspector = self.widget(IDSAlertInspector)

        inspector.show_alert(self.sample_alert())
        inspector.clear_alert()

        self.assertIsNone(
            inspector.selected_alert_id()
        )

    def test_inspector_unavailable(self):

        inspector = self.widget(IDSAlertInspector)

        inspector.show_alert(self.sample_alert())
        inspector.show_unavailable()

        self.assertIsNone(
            inspector.selected_alert_id()
        )

        self.assertEqual(
            inspector.details_box.toPlainText(),
            ""
        )

    def test_severity_panel(self):

        panel = self.widget(IDSSeverityPanel)

        self.assertEqual(len(panel.cards), 7)

    def test_severity_statistics(self):

        panel = self.widget(IDSSeverityPanel)

        panel.update_statistics({
            "total": 5,
            "critical": 0,
            "high": 2,
            "medium": 1,
            "low": 2,
            "informational": 0,
            "unclassified": 0
        })

    def test_inconsistent_severity_statistics(self):

        panel = self.widget(IDSSeverityPanel)

        with self.assertRaises(ValueError):

            panel.update_statistics({
                "total": 10,
                "critical": 0,
                "high": 1,
                "medium": 0,
                "low": 0,
                "informational": 0,
                "unclassified": 0
            })

    def test_page_alert_selection(self):

        alert = self.sample_alert()

        with patch(
            "frontend.pages.ids_investigation.get_recent_alerts",
            return_value=[alert]
        ), patch(
            "frontend.pages.ids_investigation.get_alert",
            return_value=alert
        ) as repository:

            page = self.widget(IDSInvestigationPage)

            page.alert_table.selectRow(0)

            repository.assert_called_with(1)

            self.assertEqual(
                page.alert_inspector.selected_alert_id(),
                1
            )

    def test_page_refresh_clears_inspector(self):

        alert = self.sample_alert()

        with patch(
            "frontend.pages.ids_investigation.get_recent_alerts",
            return_value=[alert]
        ), patch(
            "frontend.pages.ids_investigation.get_alert",
            return_value=alert
        ):

            page = self.widget(IDSInvestigationPage)

            page.alert_table.selectRow(0)
            page.refresh_alerts()

            self.assertIsNone(
                page.alert_inspector.selected_alert_id()
            )

    def test_page_combined_query(self):

        with patch(
            "frontend.pages.ids_investigation.get_recent_alerts",
            return_value=[]
        ) as repository:

            page = self.widget(IDSInvestigationPage)

            filters = page.filters

            filters.endpoint_input.setText("192.0.2.10")

            filters.severity_selector.setCurrentIndex(
                filters.severity_selector.findData("low")
            )

            filters.apply_filters()

            repository.assert_called_with(
                execution_id=None,
                severity="low",
                endpoint="192.0.2.10",
                limit=500
            )

    def test_page_external_operation_block(self):

        page = self.widget(IDSInvestigationPage)

        page.set_external_blocked(True)

        self.assertFalse(page.start_button.isEnabled())

        self.assertFalse(page.browse_button.isEnabled())


if __name__ == "__main__":

    unittest.main(verbosity=2)
