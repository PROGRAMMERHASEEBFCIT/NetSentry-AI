"""Regression tests for the network topology layout engine."""

import math
import unittest

import networkx as nx

from topology.graph_layout import TopologyGraphLayout
from topology.topology_limits import TopologyLimits
from core.resource_errors import ResourceLimitExceeded


class GraphLayoutTests(unittest.TestCase):

    def setUp(self):

        self.layout = TopologyGraphLayout()

        self.graph = nx.DiGraph()

        self.graph.add_edges_from([
            ("A", "B"),
            ("B", "C"),
            ("C", "A"),
            ("B", "A")
        ])

    def test_empty_graph(self):

        self.assertEqual(
            self.layout.calculate(nx.DiGraph()),
            {}
        )

    def test_single_endpoint(self):

        graph = nx.DiGraph()
        graph.add_node("A")

        self.assertEqual(
            self.layout.calculate(graph),
            {"A": (0.0, 0.0)}
        )

    def test_all_endpoints_positioned(self):

        positions = self.layout.calculate(self.graph)

        self.assertEqual(
            set(positions),
            set(self.graph.nodes)
        )

    def test_finite_coordinates(self):

        positions = self.layout.calculate(self.graph)

        for x, y in positions.values():

            self.assertTrue(math.isfinite(x))
            self.assertTrue(math.isfinite(y))

    def test_normalized_coordinates(self):

        positions = self.layout.calculate(self.graph)

        for x, y in positions.values():

            self.assertLessEqual(abs(x), 1.000001)
            self.assertLessEqual(abs(y), 1.000001)

    def test_deterministic_layout(self):

        first = self.layout.calculate(self.graph)
        second = self.layout.calculate(self.graph)

        self.assertEqual(first, second)

    def test_graph_not_modified(self):

        nodes = list(self.graph.nodes)
        edges = list(self.graph.edges)

        self.layout.calculate(self.graph)

        self.assertEqual(list(self.graph.nodes), nodes)
        self.assertEqual(list(self.graph.edges), edges)

    def test_undirected_graph_rejected(self):

        with self.assertRaises(TypeError):

            self.layout.calculate(nx.Graph())

    def test_multigraph_rejected(self):

        with self.assertRaises(TypeError):

            self.layout.calculate(nx.MultiDiGraph())

    def test_invalid_graph_rejected(self):

        with self.assertRaises(TypeError):

            self.layout.calculate(None)

    def test_invalid_limits(self):

        with self.assertRaises(TypeError):

            TopologyGraphLayout(limits="invalid")

    def test_invalid_iterations(self):

        for value in (0, -1, 201, True, 1.5, "50"):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    TopologyGraphLayout(iterations=value)

    def test_invalid_seed(self):

        for value in (-1, 2**32, True, 1.5, "42"):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    TopologyGraphLayout(seed=value)

    def test_endpoint_limit(self):

        layout = TopologyGraphLayout(
            TopologyLimits(max_visual_endpoints=2)
        )

        with self.assertRaises(ResourceLimitExceeded):

            layout.calculate(self.graph)

    def test_connection_limit(self):

        layout = TopologyGraphLayout(
            TopologyLimits(max_visual_connections=2)
        )

        with self.assertRaises(ResourceLimitExceeded):

            layout.calculate(self.graph)

    def test_disconnected_endpoints(self):

        graph = nx.DiGraph()

        graph.add_nodes_from(["A", "B", "C", "D"])

        positions = self.layout.calculate(graph)

        self.assertEqual(len(positions), 4)

    def test_ipv6_endpoints(self):

        graph = nx.DiGraph()

        graph.add_edge(
            "2001:db8::1",
            "2001:db8::2"
        )

        positions = self.layout.calculate(graph)

        self.assertEqual(
            set(positions),
            set(graph.nodes)
        )

    def test_self_connection(self):

        graph = nx.DiGraph()

        graph.add_edge("A", "A")

        self.assertEqual(
            self.layout.calculate(graph),
            {"A": (0.0, 0.0)}
        )

    def test_frozen_graph(self):

        graph = nx.freeze(self.graph)

        positions = self.layout.calculate(graph)

        self.assertEqual(len(positions), 3)

    def test_maximum_supported_graph(self):

        graph = nx.DiGraph()

        graph.add_nodes_from(range(200))

        for index in range(200):

            graph.add_edge(index, (index + 1) % 200)
            graph.add_edge(index, (index + 3) % 200)

        positions = self.layout.calculate(graph)

        self.assertEqual(len(positions), 200)

        self.assertEqual(graph.number_of_edges(), 400)

        for x, y in positions.values():

            self.assertTrue(math.isfinite(x))
            self.assertTrue(math.isfinite(y))


if __name__ == "__main__":

    unittest.main(verbosity=2)
