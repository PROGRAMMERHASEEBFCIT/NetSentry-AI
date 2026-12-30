"""Regression tests for the tabbed investigation workspace."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import unittest
from unittest.mock import patch

from PySide6.QtWidgets import QApplication

from frontend.pages.network_topology import NetworkTopologyPage
from tests.graph_snapshot_tester import GraphSnapshotFixture


class InvestigationWorkspaceTests(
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
            source=self.destination,
            destination=self.source,
            offset=5
        )

        self.store_edge(
            source="2001:db8::1",
            destination="2001:db8::2",
            offset=10
        )

        self.finalize()

        module = "frontend.pages.network_topology"

        self.enterContext(
            patch(
                module + ".get_recent_alerts",
                return_value=[]
            )
        )

        self.enterContext(
            patch(
                module + ".get_alert_statistics",
                return_value={"total": 0}
            )
        )

        self.page = NetworkTopologyPage()
        self.page.refresh_sessions()

        self.tabs = self.page.investigation_tabs
        self.table = self.page.communication_table.table

        self.app.processEvents()

    def tearDown(self):

        self.page.clear_dashboard()
        self.page.close()
        self.page.deleteLater()

        self.app.processEvents()

        super().tearDown()

    def test_tab_count(self):

        self.assertEqual(self.tabs.count(), 2)

    def test_network_map_title(self):

        self.assertEqual(
            self.tabs.tabText(0),
            "Network Map"
        )

    def test_communication_title(self):

        self.assertEqual(
            self.tabs.tabText(1),
            "Communication Intelligence"
        )

    def test_default_tab(self):

        self.assertEqual(
            self.tabs.currentIndex(), 0
        )

    def test_table_relationships(self):

        self.tabs.setCurrentIndex(1)

        self.assertEqual(
            self.table.rowCount(), 3
        )

    def test_source_navigation(self):

        self.tabs.setCurrentIndex(1)

        address = self.table.item(0, 0).text()

        self.table.cellDoubleClicked.emit(0, 0)

        self.assertEqual(
            self.tabs.currentIndex(), 0
        )

        self.assertEqual(
            self.page.graph_widget.statistics()[
                "selected_endpoint"
            ],
            address
        )

    def test_destination_navigation(self):

        self.tabs.setCurrentIndex(1)

        address = self.table.item(0, 1).text()

        self.table.cellDoubleClicked.emit(0, 1)

        self.assertEqual(
            self.tabs.currentIndex(), 0
        )

        self.assertEqual(
            self.page.graph_widget.statistics()[
                "selected_endpoint"
            ],
            address
        )

    def test_numeric_cell_does_not_navigate(self):

        self.tabs.setCurrentIndex(1)

        self.table.cellDoubleClicked.emit(0, 2)

        self.assertEqual(
            self.tabs.currentIndex(), 1
        )

    def test_graph_preserved(self):

        graph = self.page._graph

        self.tabs.setCurrentIndex(1)
        self.tabs.setCurrentIndex(0)

        self.assertIs(self.page._graph, graph)

        self.assertEqual(
            graph.number_of_nodes(), 4
        )

    def test_selection_preserved(self):

        self.page.graph_widget.select_endpoint(
            self.source
        )

        self.tabs.setCurrentIndex(1)
        self.tabs.setCurrentIndex(0)

        self.assertEqual(
            self.page.graph_widget.statistics()[
                "selected_endpoint"
            ],
            self.source
        )

    def test_filtered_table(self):

        self.page.ip_version_filter.setCurrentIndex(
            self.page.ip_version_filter.findData(6)
        )

        self.tabs.setCurrentIndex(1)

        self.assertEqual(
            self.table.rowCount(), 1
        )

    def test_reset_filters(self):

        self.page.ip_version_filter.setCurrentIndex(
            self.page.ip_version_filter.findData(6)
        )

        self.page.reset_graph_filters()

        self.tabs.setCurrentIndex(1)

        self.assertEqual(
            self.table.rowCount(), 3
        )

    def test_security_summary_preserved(self):

        summary = self.page.security_summary.text()

        self.tabs.setCurrentIndex(1)
        self.tabs.setCurrentIndex(0)

        self.assertEqual(
            self.page.security_summary.text(),
            summary
        )

    def test_dashboard_cleanup(self):

        self.tabs.setCurrentIndex(1)

        self.page.clear_dashboard()

        self.assertEqual(
            self.table.rowCount(), 0
        )

        self.assertIsNone(self.page._graph)


if __name__ == "__main__":
    unittest.main()
