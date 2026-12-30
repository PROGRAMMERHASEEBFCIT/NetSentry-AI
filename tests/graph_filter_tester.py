"""Regression tests for topology graph filtering."""

import unittest

import networkx as nx

from topology.graph_filter import TopologyGraphFilter


class GraphFilterTests(unittest.TestCase):

    def setUp(self):

        self.engine = TopologyGraphFilter()
        self.graph = nx.DiGraph()

        endpoints = [
            ("192.168.1.1", 4, "private"),
            ("8.8.8.8", 4, "global"),
            ("1.1.1.1", 4, "global"),
            ("2606:4700::1111", 6, "global"),
            ("fe80::1", 6, "link_local")
        ]

        for address, version, scope in endpoints:

            self.graph.add_node(
                address,
                ip_version=version,
                address_scope=scope
            )

        self.graph.add_edge(
            "192.168.1.1",
            "8.8.8.8",
            packet_count=10,
            byte_count=1000
        )

        self.graph.add_edge(
            "8.8.8.8",
            "1.1.1.1",
            packet_count=20,
            byte_count=2000
        )

        self.graph.add_edge(
            "fe80::1",
            "2606:4700::1111",
            packet_count=30,
            byte_count=3000
        )

        self.graph.graph.update({
            "mapped_packets": 60,
            "mapped_bytes": 6000,
            "total_endpoints": 5,
            "total_connections": 3
        })

    def test_no_filter(self):

        result = self.engine.apply(self.graph)

        self.assertEqual(result.number_of_nodes(), 5)
        self.assertEqual(result.number_of_edges(), 3)

    def test_ipv4_filter(self):

        result = self.engine.apply(
            self.graph,
            ip_version=4
        )

        self.assertEqual(result.number_of_nodes(), 3)
        self.assertEqual(result.number_of_edges(), 2)

    def test_ipv6_filter(self):

        result = self.engine.apply(
            self.graph,
            ip_version=6
        )

        self.assertEqual(result.number_of_nodes(), 2)
        self.assertEqual(result.number_of_edges(), 1)

    def test_global_filter(self):

        result = self.engine.apply(
            self.graph,
            address_scope="global"
        )

        self.assertEqual(result.number_of_nodes(), 3)

    def test_private_filter(self):

        result = self.engine.apply(
            self.graph,
            address_scope="private"
        )

        self.assertEqual(
            list(result.nodes),
            ["192.168.1.1"]
        )

    def test_combined_filter(self):

        result = self.engine.apply(
            self.graph,
            ip_version=4,
            address_scope="global"
        )

        self.assertEqual(result.number_of_nodes(), 2)
        self.assertEqual(result.number_of_edges(), 1)

    def test_empty_result(self):

        result = self.engine.apply(
            self.graph,
            address_scope="multicast"
        )

        self.assertEqual(result.number_of_nodes(), 0)
        self.assertEqual(result.number_of_edges(), 0)

    def test_original_graph_preserved(self):

        self.engine.apply(
            self.graph,
            ip_version=6
        )

        self.assertEqual(self.graph.number_of_nodes(), 5)
        self.assertEqual(self.graph.number_of_edges(), 3)

    def test_filtered_packet_count(self):

        result = self.engine.apply(
            self.graph,
            ip_version=6
        )

        self.assertEqual(
            result.graph["displayed_packets"],
            30
        )

    def test_filtered_byte_count(self):

        result = self.engine.apply(
            self.graph,
            ip_version=6
        )

        self.assertEqual(
            result.graph["displayed_bytes"],
            3000
        )

    def test_packet_coverage(self):

        result = self.engine.apply(
            self.graph,
            ip_version=6
        )

        self.assertEqual(
            result.graph["displayed_packet_percent"],
            50.0
        )

    def test_hidden_endpoint_count(self):

        result = self.engine.apply(
            self.graph,
            ip_version=6
        )

        self.assertEqual(
            result.graph["filter_hidden_endpoints"],
            3
        )

    def test_hidden_connection_count(self):

        result = self.engine.apply(
            self.graph,
            ip_version=6
        )

        self.assertEqual(
            result.graph["filter_hidden_connections"],
            2
        )

    def test_filter_active(self):

        result = self.engine.apply(
            self.graph,
            ip_version=4
        )

        self.assertTrue(result.graph["filter_active"])

    def test_filter_inactive(self):

        result = self.engine.apply(self.graph)

        self.assertFalse(result.graph["filter_active"])

    def test_invalid_ip_version(self):

        with self.assertRaises(ValueError):

            self.engine.apply(
                self.graph,
                ip_version=5
            )

    def test_invalid_ip_version_type(self):

        with self.assertRaises(ValueError):

            self.engine.apply(
                self.graph,
                ip_version="4"
            )

    def test_invalid_scope(self):

        with self.assertRaises(ValueError):

            self.engine.apply(
                self.graph,
                address_scope="unknown"
            )

    def test_invalid_graph(self):

        with self.assertRaises(TypeError):

            self.engine.apply(nx.Graph())

    def test_frozen_result(self):

        result = self.engine.apply(self.graph)

        self.assertTrue(nx.is_frozen(result))

    def test_empty_graph(self):

        result = self.engine.apply(nx.DiGraph())

        self.assertEqual(result.number_of_nodes(), 0)

        self.assertEqual(
            result.graph["displayed_packet_percent"],
            0.0
        )


if __name__ == "__main__":
    unittest.main()
