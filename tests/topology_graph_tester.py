"""Regression tests for the interactive topology renderer."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import unittest
from unittest.mock import Mock

import numpy as np
import networkx as nx

from PySide6.QtWidgets import QApplication

from frontend.widgets.topology_graph import TopologyGraphWidget
from topology.graph_layout import TopologyGraphLayout
from core.resource_errors import ResourceLimitExceeded


class TopologyGraphTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):

        self.widget = TopologyGraphWidget()

        self.graph = nx.DiGraph()

        self.graph.add_node(
            "192.0.2.1",
            total_bytes=300,
            address_scope="private"
        )

        self.graph.add_node(
            "192.0.2.2",
            total_bytes=200,
            address_scope="global"
        )

        self.graph.add_node(
            "2001:db8::1",
            total_bytes=100,
            address_scope="other"
        )

        self.graph.add_edge(
            "192.0.2.1",
            "192.0.2.2",
            byte_count=200
        )

        self.graph.add_edge(
            "192.0.2.2",
            "192.0.2.1",
            byte_count=100
        )

        self.positions = TopologyGraphLayout().calculate(
            self.graph
        )

    def tearDown(self):

        self.widget.clear_graph()
        self.widget.close()
        self.widget.deleteLater()
        self.app.processEvents()

    def load(self):

        self.widget.set_graph(
            self.graph,
            self.positions
        )

    def test_initial_state(self):

        self.assertEqual(
            self.widget.statistics()["nodes"], 0
        )

    def test_render_nodes(self):

        self.load()

        self.assertEqual(
            len(self.widget.scatter.points()), 3
        )

    def test_render_edges(self):

        self.load()

        self.assertEqual(
            self.widget.statistics()["edges"], 2
        )

    def test_select_endpoint(self):

        self.load()

        self.assertTrue(
            self.widget.select_endpoint("192.0.2.1")
        )

    def test_selection_signal(self):

        self.load()

        selected = []

        self.widget.endpoint_selected.connect(
            selected.append
        )

        self.widget.select_endpoint("192.0.2.1")

        self.assertEqual(selected, ["192.0.2.1"])

    def test_unknown_endpoint(self):

        self.load()

        self.assertFalse(
            self.widget.select_endpoint("unknown")
        )

    def test_selection_without_graph(self):

        self.assertFalse(
            self.widget.select_endpoint("192.0.2.1")
        )

    def test_empty_click_array(self):

        self.load()

        points = np.array([], dtype=object)

        self.widget._on_node_clicked(
            self.widget.scatter,
            points,
            None
        )

        self.assertIsNone(
            self.widget.statistics()["selected_endpoint"]
        )

    def test_single_click_array(self):

        self.load()

        point = Mock()
        point.data.return_value = "192.0.2.1"

        points = np.array([point], dtype=object)

        self.widget._on_node_clicked(
            self.widget.scatter,
            points,
            None
        )

        self.assertEqual(
            self.widget.statistics()["selected_endpoint"],
            "192.0.2.1"
        )

    def test_multiple_click_array(self):

        self.load()

        first = Mock()
        first.data.return_value = "192.0.2.1"

        second = Mock()
        second.data.return_value = "192.0.2.2"

        points = np.array(
            [first, second],
            dtype=object
        )

        self.widget._on_node_clicked(
            self.widget.scatter,
            points,
            None
        )

        self.assertEqual(
            self.widget.statistics()["selected_endpoint"],
            "192.0.2.1"
        )

    def test_clear_graph(self):

        self.load()

        self.widget.clear_graph()

        self.assertEqual(
            self.widget.statistics()["nodes"], 0
        )

        self.assertEqual(
            self.widget.statistics()["edges"], 0
        )

        self.assertEqual(
            len(self.widget.scatter.points()), 0
        )

    def test_reload_graph(self):

        self.load()
        self.load()

        self.assertEqual(
            self.widget.statistics()["edges"], 2
        )

    def test_empty_graph(self):

        self.widget.set_graph(nx.DiGraph(), {})

        self.assertEqual(
            self.widget.statistics()["nodes"], 0
        )

    def test_incomplete_positions(self):

        with self.assertRaises(ValueError):

            self.widget.set_graph(self.graph, {})

    def test_invalid_coordinates(self):

        positions = dict(self.positions)

        positions["192.0.2.1"] = (
            float("nan"), 0.0
        )

        with self.assertRaises(ValueError):

            self.widget.set_graph(
                self.graph,
                positions
            )

    def test_oversized_graph(self):

        graph = nx.DiGraph()
        graph.add_nodes_from(range(201))

        with self.assertRaises(ResourceLimitExceeded):

            self.widget.set_graph(graph, {})

    def test_self_connection(self):

        self.graph.add_edge(
            "192.0.2.1",
            "192.0.2.1",
            byte_count=100
        )

        self.load()

        self.assertEqual(
            self.widget.statistics()["edges"], 3
        )

    def test_reciprocal_paths(self):

        self.load()

        first = self.widget._connection_path(
            "192.0.2.1",
            "192.0.2.2"
        )

        second = self.widget._connection_path(
            "192.0.2.2",
            "192.0.2.1"
        )

        self.assertFalse(first.isEmpty())
        self.assertFalse(second.isEmpty())
        self.assertNotEqual(first, second)

    def test_reset_view(self):

        self.load()

        self.widget.reset_view()

        self.app.processEvents()

    def test_invalid_graph_type(self):

        with self.assertRaises(TypeError):

            self.widget.set_graph(nx.Graph(), {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
