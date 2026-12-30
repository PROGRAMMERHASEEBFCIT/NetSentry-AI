"""Integration tests for topology endpoint search controls."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import unittest

from PySide6.QtWidgets import QApplication

from frontend.pages.network_topology import NetworkTopologyPage
from tests.graph_snapshot_tester import GraphSnapshotFixture
from database.monitoring_repository import start_run, finish_run


class SearchIntegrationTests(
    GraphSnapshotFixture,
    unittest.TestCase
):

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        super().setUp()

        self.store_edge()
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

    def test_exact_search(self):

        self.page.endpoint_search.setText(self.source)

        self.assertEqual(
            self.page.search_results.count(),
            1
        )

        self.assertEqual(
            self.page.search_results.currentData(),
            self.source
        )

    def test_partial_search(self):

        self.page.endpoint_search.setText("192.0.2")

        self.assertEqual(
            self.page.search_results.count(),
            2
        )

    def test_locate_updates_inspector(self):

        self.page.endpoint_search.setText(self.source)

        self.assertTrue(
            self.page.locate_search_result()
        )

        self.assertEqual(
            self.page.endpoint_address.text(),
            self.source
        )

    def test_locate_highlights_graph(self):

        self.page.endpoint_search.setText(self.source)
        self.page.locate_search_result()

        self.assertEqual(
            self.page.graph_widget.statistics()[
                "selected_endpoint"
            ],
            self.source
        )

    def test_no_match_disables_controls(self):

        self.page.endpoint_search.setText("invalid-address")

        self.assertEqual(
            self.page.search_results.count(),
            0
        )

        self.assertFalse(
            self.page.locate_button.isEnabled()
        )

        self.assertFalse(
            self.page.search_results.isEnabled()
        )

    def test_matching_search_enables_controls(self):

        self.page.endpoint_search.setText(self.source)

        self.assertTrue(
            self.page.locate_button.isEnabled()
        )

        self.assertTrue(
            self.page.search_results.isEnabled()
        )

    def test_search_reset(self):

        self.page.endpoint_search.setText(self.source)
        self.page.reset_endpoint_search()

        self.assertEqual(
            self.page.endpoint_search.text(),
            ""
        )

        self.assertEqual(
            self.page.search_results.count(),
            0
        )

    def test_locate_without_result(self):

        self.assertFalse(
            self.page.locate_search_result()
        )

    def test_clear_dashboard_resets_search(self):

        self.page.endpoint_search.setText(self.source)
        self.page.clear_dashboard()

        self.assertEqual(
            self.page.endpoint_search.text(),
            ""
        )

        self.assertFalse(
            self.page.locate_button.isEnabled()
        )

    def test_session_switch_resets_search(self):

        self.page.endpoint_search.setText(self.source)

        other_run = start_run("test-interface")

        finish_run(other_run, status="stopped")

        self.page.refresh_sessions()

        self.page.endpoint_search.setText(self.source)

        index = self.page.session_selector.findData(
            other_run
        )

        self.assertGreaterEqual(index, 0)

        self.page.session_selector.setCurrentIndex(index)

        self.assertEqual(
            self.page.endpoint_search.text(),
            ""
        )

        self.assertEqual(
            self.page.search_results.count(),
            0
        )

    def test_search_preserves_graph(self):

        before = self.page.graph_widget.statistics()

        self.page.endpoint_search.setText(self.source)

        after = self.page.graph_widget.statistics()

        self.assertEqual(before["nodes"], after["nodes"])
        self.assertEqual(before["edges"], after["edges"])

    def test_locate_button_interaction(self):

        self.page.endpoint_search.setText(self.source)

        self.page.locate_button.click()

        self.assertEqual(
            self.page.endpoint_address.text(),
            self.source
        )


if __name__ == "__main__":
    unittest.main()
