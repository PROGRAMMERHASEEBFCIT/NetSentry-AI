"""Integration tests for interactive topology filtering."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import unittest
from unittest.mock import patch

from PySide6.QtWidgets import QApplication

from frontend.pages.network_topology import NetworkTopologyPage
from tests.graph_snapshot_tester import GraphSnapshotFixture
from database.monitoring_repository import start_run, finish_run


class FilterIntegrationTests(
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

        self.page = NetworkTopologyPage()
        self.page.resize(1400, 900)
        self.page.refresh_sessions()

        self.app.processEvents()

    def tearDown(self):

        self.page.clear_dashboard()
        self.page.close()
        self.page.deleteLater()

        self.app.processEvents()

        super().tearDown()

    def select_version(self, version):

        index = self.page.ip_version_filter.findData(version)

        self.assertGreaterEqual(index, 0)

        self.page.ip_version_filter.setCurrentIndex(index)

    def select_scope(self, scope):

        index = self.page.scope_filter.findData(scope)

        self.assertGreaterEqual(index, 0)

        self.page.scope_filter.setCurrentIndex(index)

    def test_initial_graph(self):

        self.assertEqual(
            self.page._graph.number_of_nodes(), 4
        )

    def test_ipv4_filter(self):

        self.select_version(4)

        self.assertEqual(
            self.page._graph.number_of_nodes(), 2
        )

        self.assertEqual(
            self.page._graph.number_of_edges(), 1
        )

    def test_ipv6_filter(self):

        self.select_version(6)

        self.assertEqual(
            self.page._graph.number_of_nodes(), 2
        )

        self.assertTrue(all(
            ":" in address
            for address in self.page._graph.nodes
        ))

    def test_empty_filter(self):

        self.select_scope("multicast")

        self.assertEqual(
            self.page._graph.number_of_nodes(), 0
        )

    def test_reset_filters(self):

        self.select_version(6)
        self.page.reset_filters_button.click()

        self.assertEqual(
            self.page._graph.number_of_nodes(), 4
        )

        self.assertEqual(
            self.page.ip_version_filter.currentIndex(), 0
        )

    def test_original_graph_preserved(self):

        self.select_version(6)

        self.assertEqual(
            self.page._original_graph.number_of_nodes(), 4
        )

        self.assertEqual(
            self.page._original_graph.number_of_edges(), 2
        )

    def test_search_respects_filter(self):

        self.select_version(6)

        self.page.endpoint_search.setText("192.0.2")

        self.assertEqual(
            self.page.search_results.count(), 0
        )

    def test_search_updates_after_filter(self):

        self.page.endpoint_search.setText("192.0.2")

        self.assertEqual(
            self.page.search_results.count(), 2
        )

        self.select_version(6)

        self.assertEqual(
            self.page.search_results.count(), 0
        )

    def test_selection_cleared(self):

        self.page.graph_widget.select_endpoint(
            self.source
        )

        self.select_version(6)

        self.assertIsNone(
            self.page.graph_widget.statistics()[
                "selected_endpoint"
            ]
        )

    def test_full_session_totals_preserved(self):

        endpoints = self.page.endpoint_card.value.text()
        traffic = self.page.traffic_card.value.text()
        coverage = self.page.coverage_card.value.text()

        self.select_version(6)

        self.assertEqual(
            self.page.endpoint_card.value.text(),
            endpoints
        )

        self.assertEqual(
            self.page.traffic_card.value.text(),
            traffic
        )

        self.assertEqual(
            self.page.coverage_card.value.text(),
            coverage
        )

    def test_clear_dashboard_resets_filters(self):

        self.select_version(6)
        self.page.clear_dashboard()

        self.assertIsNone(self.page._original_graph)

        self.assertEqual(
            self.page.ip_version_filter.currentIndex(), 0
        )

    def test_session_switch_resets_filters(self):

        other_run = start_run("test-interface")

        finish_run(other_run, status="stopped")

        self.page.refresh_sessions()

        self.select_version(6)

        self.page.session_selector.setCurrentIndex(
            self.page.session_selector.findData(other_run)
        )

        self.assertEqual(
            self.page.ip_version_filter.currentIndex(), 0
        )

        self.assertEqual(
            self.page._graph.number_of_nodes(), 0
        )

    def test_filter_failure_preserves_graph(self):

        original_nodes = set(self.page._graph.nodes)

        with patch.object(
            self.page._filter_engine,
            "apply",
            side_effect=RuntimeError("Test failure")
        ):

            self.select_version(6)

        self.assertEqual(
            set(self.page._graph.nodes),
            original_nodes
        )

        self.assertEqual(
            self.page.ip_version_filter.currentIndex(), 0
        )

    def test_combined_filter(self):

        self.select_version(6)
        self.select_scope("multicast")

        self.assertEqual(
            self.page._graph.number_of_nodes(), 0
        )

    def test_filtered_packet_count(self):

        self.select_version(6)

        self.assertEqual(
            self.page._graph.graph["displayed_packets"],
            10
        )


if __name__ == "__main__":
    unittest.main()
