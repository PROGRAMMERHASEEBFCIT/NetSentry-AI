"""Regression tests for the network topology dashboard."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import unittest

from unittest.mock import patch

from PySide6.QtWidgets import QApplication

from database.monitoring_repository import (
    start_run,
    finish_run
)

from frontend.pages.network_topology import (
    NetworkTopologyPage,
    format_bytes
)

from tests.graph_snapshot_tester import GraphSnapshotFixture


class TopologyDashboardTests(
    GraphSnapshotFixture,
    unittest.TestCase
):

    @classmethod
    def setUpClass(cls):

        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):

        super().setUp()

        self.page = NetworkTopologyPage()

        self.page.resize(1200, 850)

        self.addCleanup(self.cleanup_page)

    def cleanup_page(self):

        self.page.clear_dashboard()
        self.page.close()
        self.page.deleteLater()

        self.app.processEvents()

    def load_session(self):

        self.store_edge()
        self.finalize()

        self.page.refresh_sessions()

        self.app.processEvents()

    def test_lazy_initialization(self):

        self.assertEqual(
            self.page.session_selector.count(), 0
        )

        self.assertIsNone(self.page._graph)

    def test_empty_history(self):

        self.page.refresh_sessions()

        self.assertEqual(
            self.page.session_selector.count(), 0
        )

        self.assertIsNone(self.page._graph)

        self.assertTrue(
            self.page.status_label.text().strip()
        )

    def test_historical_session_loading(self):

        self.load_session()

        self.assertEqual(
            self.page.session_selector.currentData(),
            self.run_id
        )

    def test_graph_rendering(self):

        self.load_session()

        stats = self.page.graph_widget.statistics()

        self.assertEqual(stats["nodes"], 2)
        self.assertEqual(stats["edges"], 1)

    def test_endpoint_card(self):

        self.load_session()

        self.assertEqual(
            self.page.endpoint_card.value.text(), "2"
        )

    def test_connection_card(self):

        self.load_session()

        self.assertEqual(
            self.page.connection_card.value.text(), "1"
        )

    def test_traffic_card(self):

        self.load_session()

        self.assertEqual(
            self.page.traffic_card.value.text(), "1.00 KB"
        )

    def test_coverage_card(self):

        self.load_session()

        self.assertEqual(
            self.page.coverage_card.value.text(), "100.00%"
        )

    def test_endpoint_inspector(self):

        self.load_session()

        self.assertTrue(
            self.page.graph_widget.select_endpoint(self.source)
        )

        self.assertEqual(
            self.page.endpoint_address.text(),
            self.source
        )

        self.assertEqual(
            self.page.endpoint_fields["sent_packets"].text(),
            "10"
        )

    def test_connection_counts(self):

        self.load_session()

        self.page.graph_widget.select_endpoint(self.source)

        self.assertEqual(
            self.page.endpoint_fields["outgoing"].text(),
            "1"
        )

        self.assertEqual(
            self.page.endpoint_fields["incoming"].text(),
            "0"
        )

    def test_clear_selection(self):

        self.load_session()

        self.page.graph_widget.select_endpoint(self.source)

        self.page.clear_graph_selection()

        self.assertIsNone(
            self.page.graph_widget.statistics()[
                "selected_endpoint"
            ]
        )

        self.assertNotEqual(
            self.page.endpoint_address.text(),
            self.source
        )

    def test_refresh_preserves_selection(self):

        self.load_session()

        other = start_run("other-interface")

        finish_run(other, status="stopped")

        self.page.refresh_sessions()

        self.assertEqual(
            self.page.session_selector.currentData(),
            self.run_id
        )

    def test_session_switching(self):

        self.load_session()

        other = start_run("other-interface")

        finish_run(other, status="stopped")

        self.page.refresh_sessions()

        index = self.page.session_selector.findData(other)

        self.assertGreaterEqual(index, 0)

        self.page.session_selector.setCurrentIndex(index)

        self.assertEqual(
            self.page.graph_widget.statistics()["nodes"], 0
        )

        self.assertEqual(
            self.page.graph_widget.statistics()["edges"], 0
        )

    def test_repository_failure(self):

        self.load_session()

        with patch(
            "frontend.pages.network_topology.get_completed_runs",
            side_effect=RuntimeError("Synthetic failure")
        ):

            self.page.refresh_sessions()

        self.assertIsNone(self.page._graph)

        self.assertEqual(
            self.page.graph_widget.statistics()["nodes"], 0
        )

    def test_graph_loading_failure(self):

        self.load_session()

        with patch.object(
            self.page._builder,
            "build",
            side_effect=RuntimeError("Synthetic failure")
        ):

            self.page.load_selected_session()

        self.assertIsNone(self.page._graph)

        self.assertEqual(
            self.page.graph_widget.statistics()["nodes"], 0
        )

    def test_graph_navigation(self):

        self.load_session()

        self.page.zoom_graph(0.8)
        self.page.zoom_graph(1.25)

        self.page.graph_widget.reset_view()

        self.assertEqual(
            self.page.graph_widget.statistics()["nodes"], 2
        )

    def test_dashboard_cleanup(self):

        self.load_session()

        self.page.clear_dashboard()

        self.assertIsNone(self.page._graph)

        self.assertEqual(
            self.page.graph_widget.statistics()["nodes"], 0
        )

        self.assertEqual(
            self.page.endpoint_card.value.text(), "--"
        )

    def test_byte_formatting(self):

        self.assertEqual(format_bytes(0), "0 B")
        self.assertEqual(format_bytes(999), "999 B")
        self.assertEqual(format_bytes(1000), "1.00 KB")
        self.assertEqual(format_bytes(1000000), "1.00 MB")


if __name__ == "__main__":
    unittest.main(verbosity=2)
