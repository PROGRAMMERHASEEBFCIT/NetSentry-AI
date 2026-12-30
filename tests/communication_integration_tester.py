"""Integration tests for communication relationship tables."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import unittest

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from frontend.pages.network_topology import NetworkTopologyPage
from tests.graph_snapshot_tester import GraphSnapshotFixture


class CommunicationIntegrationTests(
    GraphSnapshotFixture,
    unittest.TestCase
):

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):

        super().setUp()

        self.store_edge(
            packets=10,
            byte_count=900
        )

        self.store_edge(
            source=self.destination,
            destination=self.source,
            packets=20,
            byte_count=2500,
            offset=5
        )

        self.store_edge(
            source="2001:db8::1",
            destination="2001:db8::2",
            packets=100,
            byte_count=1200000,
            offset=10
        )

        self.finalize()

        self.page = NetworkTopologyPage()
        self.page.refresh_sessions()

        self.widget = self.page.communication_table
        self.table = self.widget.table

        self.app.processEvents()

    def tearDown(self):

        self.page.clear_dashboard()
        self.page.close()
        self.page.deleteLater()

        self.app.processEvents()

        super().tearDown()

    def numeric_values(self, column):

        return [
            self.table.item(row, column).data(
                Qt.ItemDataRole.UserRole
            )
            for row in range(self.table.rowCount())
        ]

    def test_initial_relationship_count(self):

        self.assertEqual(self.table.rowCount(), 3)

    def test_traffic_descending_sort(self):

        self.table.sortItems(
            3, Qt.SortOrder.DescendingOrder
        )

        self.assertEqual(
            self.numeric_values(3),
            [1200000, 2500, 900]
        )

    def test_traffic_ascending_sort(self):

        self.table.sortItems(
            3, Qt.SortOrder.AscendingOrder
        )

        self.assertEqual(
            self.numeric_values(3),
            [900, 2500, 1200000]
        )

    def test_packet_numeric_sort(self):

        self.table.sortItems(
            2, Qt.SortOrder.DescendingOrder
        )

        self.assertEqual(
            self.numeric_values(2),
            [100, 20, 10]
        )

    def test_endpoint_selection(self):

        self.page.graph_widget.select_endpoint(
            self.source
        )

        self.assertEqual(self.table.rowCount(), 2)

    def test_direction_classification(self):

        self.page.graph_widget.select_endpoint(
            self.source
        )

        directions = {
            self.table.item(row, 5).text()
            for row in range(self.table.rowCount())
        }

        self.assertEqual(
            directions,
            {"Incoming", "Outgoing"}
        )

    def test_clear_selection(self):

        self.page.graph_widget.select_endpoint(
            self.source
        )

        self.page.clear_graph_selection()

        self.assertEqual(self.table.rowCount(), 3)

    def test_ipv6_filter(self):

        self.page.ip_version_filter.setCurrentIndex(
            self.page.ip_version_filter.findData(6)
        )

        self.assertEqual(self.table.rowCount(), 1)

    def test_empty_filter(self):

        self.page.scope_filter.setCurrentIndex(
            self.page.scope_filter.findData("multicast")
        )

        self.assertEqual(self.table.rowCount(), 0)

    def test_reset_filters(self):

        self.page.ip_version_filter.setCurrentIndex(
            self.page.ip_version_filter.findData(6)
        )

        self.page.reset_graph_filters()

        self.assertEqual(self.table.rowCount(), 3)

    def test_dashboard_reset(self):

        self.page.clear_dashboard()

        self.assertEqual(self.table.rowCount(), 0)

    def test_source_double_click(self):

        address = self.table.item(0, 0).text()

        self.table.cellDoubleClicked.emit(0, 0)

        self.assertEqual(
            self.page.graph_widget.statistics()[
                "selected_endpoint"
            ],
            address
        )

    def test_destination_double_click(self):

        address = self.table.item(0, 1).text()

        self.table.cellDoubleClicked.emit(0, 1)

        self.assertEqual(
            self.page.graph_widget.statistics()[
                "selected_endpoint"
            ],
            address
        )

    def test_numeric_column_does_not_select_endpoint(self):

        self.table.cellDoubleClicked.emit(0, 3)

        self.assertIsNone(
            self.page.graph_widget.statistics()[
                "selected_endpoint"
            ]
        )

    def test_summary_accuracy(self):

        self.assertIn(
            "130 packets",
            self.widget.summary.text()
        )

        self.assertIn(
            "3 relationships",
            self.widget.summary.text()
        )

    def test_protocol_display(self):

        for row in range(self.table.rowCount()):

            self.assertEqual(
                self.table.item(row, 4).text(),
                "TCP"
            )


if __name__ == "__main__":
    unittest.main()
