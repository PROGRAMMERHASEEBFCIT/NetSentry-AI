"""Integration tests for interactive endpoint intelligence."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import unittest

from PySide6.QtWidgets import QApplication

from frontend.pages.network_topology import NetworkTopologyPage
from tests.graph_snapshot_tester import GraphSnapshotFixture


class TooltipIntegrationTests(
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
        self.page.refresh_sessions()

        self.widget = self.page.graph_widget

        self.app.processEvents()

    def tearDown(self):

        self.page.clear_dashboard()
        self.page.close()
        self.page.deleteLater()

        self.app.processEvents()

        super().tearDown()

    def tooltip(self, address):

        return self.widget._build_hover_tooltip(
            0, 0, address
        )

    def test_tooltip_address(self):

        self.assertIn(
            self.source,
            self.tooltip(self.source)
        )

    def test_tooltip_packet_accuracy(self):

        self.assertIn(
            "Packets sent: 10",
            self.tooltip(self.source)
        )

    def test_tooltip_unknown_endpoint(self):

        self.assertEqual(
            self.tooltip("invalid-address"),
            ""
        )

    def test_tooltip_invalid_data(self):

        self.assertEqual(
            self.tooltip(None),
            ""
        )

    def test_hover_preserves_selection(self):

        self.tooltip(self.source)

        self.assertIsNone(
            self.widget.statistics()["selected_endpoint"]
        )

    def test_hover_preserves_existing_selection(self):

        self.widget.select_endpoint(self.source)

        self.tooltip(self.destination)

        self.assertEqual(
            self.widget.statistics()["selected_endpoint"],
            self.source
        )

    def test_filtered_endpoint_hidden(self):

        self.page.ip_version_filter.setCurrentIndex(
            self.page.ip_version_filter.findData(6)
        )

        self.assertEqual(
            self.tooltip(self.source),
            ""
        )

    def test_filtered_endpoint_available(self):

        self.page.ip_version_filter.setCurrentIndex(
            self.page.ip_version_filter.findData(6)
        )

        self.assertIn(
            "IPv6",
            self.tooltip("2001:db8::1")
        )

    def test_reset_restores_tooltip(self):

        self.page.ip_version_filter.setCurrentIndex(
            self.page.ip_version_filter.findData(6)
        )

        self.page.reset_graph_filters()

        self.assertIn(
            self.source,
            self.tooltip(self.source)
        )

    def test_cleared_graph(self):

        self.page.clear_dashboard()

        self.assertEqual(
            self.tooltip(self.source),
            ""
        )

    def test_hover_callback_registered(self):

        self.assertEqual(
            self.widget.scatter.opts["tip"],
            self.widget._build_hover_tooltip
        )

    def test_all_visible_endpoints(self):

        for address in self.page._graph.nodes:

            with self.subTest(address=address):

                self.assertIn(
                    address,
                    self.tooltip(address)
                )


if __name__ == "__main__":
    unittest.main()
