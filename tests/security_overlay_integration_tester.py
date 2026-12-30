"""Integration tests for topology security visualization."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import unittest
from unittest.mock import patch

from PySide6.QtWidgets import QApplication

from frontend.pages.network_topology import NetworkTopologyPage
from tests.graph_snapshot_tester import GraphSnapshotFixture


class SecurityOverlayIntegrationTests(
    GraphSnapshotFixture,
    unittest.TestCase
):

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):

        super().setUp()

        self.store_edge()

        self.store_edge(
            source="2001:db8::1",
            destination="2001:db8::2",
            offset=5
        )

        self.finalize()

        self.alerts = [
            self.make_alert(1, "low", self.source),
            self.make_alert(2, "high", self.source),
            self.make_alert(3, "medium", self.destination),
            self.make_alert(4, "informational", "2001:db8::1"),
            self.make_alert(5, "low", None)
        ]

        module = "frontend.pages.network_topology"

        self.retrieval = self.enterContext(
            patch(
                module + ".get_recent_alerts",
                side_effect=self.retrieve_alerts
            )
        )

        self.statistics = self.enterContext(
            patch(
                module + ".get_alert_statistics",
                side_effect=lambda run_id: {
                    "total": len(self.retrieve_alerts(run_id))
                }
            )
        )

        self.page = NetworkTopologyPage()
        self.page.refresh_sessions()

        self.widget = self.page.graph_widget

        self.app.processEvents()

    def tearDown(self):

        self.page.clear_dashboard()
        self.page.close()
        self.page.deleteLater()

        self.app.processEvents()

        super().tearDown()

    def make_alert(self, alert_id, severity, source):

        return {
            "alert_id": alert_id,
            "run_id": self.run_id,
            "severity": severity,
            "source": source,
            "destination": None,
            "title": "Synthetic security evidence",
            "rule_id": "TEST-001"
        }

    def retrieve_alerts(self, run_id, limit=10000):

        return [
            alert for alert in self.alerts
            if alert["run_id"] == run_id
        ][:limit]

    def node_color(self, address):

        for point in self.widget.scatter.points():

            if point.data() == address:
                return point.pen().color().name().upper()

        self.fail("Endpoint not rendered")

    def test_evidence_available(self):

        self.assertTrue(self.page._security_available)

    def test_session_alert_count(self):

        self.assertEqual(self.page._security_total, 5)

    def test_associated_endpoint_count(self):

        self.assertEqual(
            len(self.page._security_overlay), 3
        )

    def test_highest_severity(self):

        self.assertEqual(
            self.page._security_overlay[self.source][
                "highest_severity"
            ],
            "high"
        )

    def test_high_severity_outline(self):

        self.assertEqual(
            self.node_color(self.source),
            "#EF4444"
        )

    def test_medium_severity_outline(self):

        self.assertEqual(
            self.node_color(self.destination),
            "#FB923C"
        )

    def test_informational_outline(self):

        self.assertEqual(
            self.node_color("2001:db8::1"),
            "#60A5FA"
        )

    def test_no_alert_outline(self):

        self.assertEqual(
            self.node_color("2001:db8::2"),
            "#1E293B"
        )

    def test_selection_outline(self):

        self.widget.select_endpoint(self.source)

        self.assertEqual(
            self.node_color(self.source),
            "#67E8F9"
        )

    def test_clear_selection_restores_severity(self):

        self.widget.select_endpoint(self.source)
        self.page.clear_graph_selection()

        self.assertEqual(
            self.node_color(self.source),
            "#EF4444"
        )

    def test_inspector_alert_count(self):

        self.widget.select_endpoint(self.source)

        self.assertIn(
            "Associated alerts: 2",
            self.page.endpoint_security.text()
        )

    def test_inspector_severity(self):

        self.widget.select_endpoint(self.source)

        self.assertIn(
            "Highest severity: High",
            self.page.endpoint_security.text()
        )

    def test_security_tooltip(self):

        tooltip = self.widget._build_hover_tooltip(
            0, 0, self.source
        )

        self.assertIn("SECURITY EVIDENCE", tooltip)
        self.assertIn("Associated alerts: 2", tooltip)
        self.assertIn("Highest severity: High", tooltip)

    def test_no_alert_safety_disclaimer(self):

        self.widget.select_endpoint("2001:db8::2")

        self.assertIn(
            "does not establish endpoint safety",
            self.page.endpoint_security.text()
        )

    def test_ipv6_filter(self):

        self.page.ip_version_filter.setCurrentIndex(
            self.page.ip_version_filter.findData(6)
        )

        self.assertEqual(
            set(self.page._security_overlay),
            {"2001:db8::1"}
        )

        self.assertEqual(
            self.node_color("2001:db8::1"),
            "#60A5FA"
        )

    def test_filter_reset(self):

        self.page.ip_version_filter.setCurrentIndex(
            self.page.ip_version_filter.findData(6)
        )

        self.page.reset_graph_filters()

        self.assertEqual(
            len(self.page._security_overlay), 3
        )

        self.assertEqual(
            self.node_color(self.source),
            "#EF4444"
        )

    def test_unattributed_alert_summary(self):

        self.assertIn(
            "1 unattributed alerts",
            self.page.security_summary.text()
        )

    def test_partial_evidence_warning(self):

        self.statistics.side_effect = None
        self.statistics.return_value = {"total": 10001}

        self.page.load_security_evidence(self.run_id)

        self.assertIn(
            "Partial evidence",
            self.page.security_summary.text()
        )

    def test_repository_failure(self):

        self.retrieval.side_effect = RuntimeError(
            "Synthetic repository failure"
        )

        self.page.load_security_evidence(self.run_id)

        self.assertFalse(self.page._security_available)
        self.assertEqual(self.page._security_overlay, {})

        self.assertIn(
            "unavailable",
            self.page.security_summary.text()
        )

        self.assertEqual(
            self.node_color(self.source),
            "#1E293B"
        )

    def test_dashboard_cleanup(self):

        self.page.clear_dashboard()

        self.assertEqual(self.page._security_overlay, {})
        self.assertEqual(self.page._security_alerts, [])
        self.assertEqual(self.widget._security_endpoints, {})

    def test_session_isolation(self):

        from database.monitoring_repository import (
            start_run,
            finish_run
        )

        other = start_run("isolated-test-interface")

        finish_run(other, status="stopped")

        self.page.refresh_sessions()

        self.page.session_selector.setCurrentIndex(
            self.page.session_selector.findData(other)
        )

        self.assertEqual(self.page._security_total, 0)
        self.assertEqual(self.page._security_overlay, {})
        self.assertEqual(self.widget._security_endpoints, {})


if __name__ == "__main__":
    unittest.main()
