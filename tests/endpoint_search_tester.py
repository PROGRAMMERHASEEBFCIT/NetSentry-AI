"""Tests for topology endpoint searching."""

import unittest

import networkx as nx

from topology.endpoint_search import EndpointSearchEngine


class EndpointSearchTests(unittest.TestCase):

    def setUp(self):

        self.engine = EndpointSearchEngine()

        self.graph = nx.DiGraph()

        self.graph.add_nodes_from([
            "192.168.1.1",
            "192.168.1.20",
            "192.168.1.25",
            "8.8.8.8",
            "2001:db8::1"
        ])

    def test_exact_ipv4(self):

        self.assertEqual(
            self.engine.search(self.graph, "192.168.1.20"),
            ["192.168.1.20"]
        )

    def test_partial_ipv4(self):

        self.assertEqual(
            len(self.engine.search(self.graph, "192.168")),
            3
        )

    def test_exact_ipv6(self):

        self.assertEqual(
            self.engine.search(self.graph, "2001:db8::1"),
            ["2001:db8::1"]
        )

    def test_expanded_ipv6(self):

        self.assertEqual(
            self.engine.search(
                self.graph,
                "2001:db8:0:0:0:0:0:1"
            ),
            ["2001:db8::1"]
        )

    def test_case_insensitive_search(self):

        self.assertEqual(
            self.engine.search(self.graph, "2001:DB8"),
            ["2001:db8::1"]
        )

    def test_empty_query(self):

        self.assertEqual(
            self.engine.search(self.graph, ""),
            []
        )

    def test_whitespace_query(self):

        self.assertEqual(
            self.engine.search(self.graph, "   "),
            []
        )

    def test_trimmed_query(self):

        self.assertEqual(
            self.engine.search(self.graph, " 8.8.8.8 "),
            ["8.8.8.8"]
        )

    def test_no_match(self):

        self.assertEqual(
            self.engine.search(self.graph, "hello"),
            []
        )

    def test_empty_graph(self):

        self.assertEqual(
            self.engine.search(nx.DiGraph(), "192"),
            []
        )

    def test_invalid_query_type(self):

        with self.assertRaises(TypeError):
            self.engine.search(self.graph, 123)

    def test_invalid_graph_type(self):

        with self.assertRaises(TypeError):
            self.engine.search([], "192")

    def test_graph_remains_unchanged(self):

        before = list(self.graph.nodes)

        self.engine.search(self.graph, "192")

        self.assertEqual(
            before,
            list(self.graph.nodes)
        )

    def test_deterministic_results(self):

        first = self.engine.search(self.graph, "192")
        second = self.engine.search(self.graph, "192")

        self.assertEqual(first, second)

    def test_exact_match_priority(self):

        self.assertEqual(
            self.engine.search(self.graph, "192.168.1.1"),
            ["192.168.1.1"]
        )


if __name__ == "__main__":
    unittest.main()
