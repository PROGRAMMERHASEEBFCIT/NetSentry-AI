"""Regression tests for endpoint intelligence tooltips."""

import unittest

import networkx as nx

from topology.endpoint_tooltip import (
    EndpointTooltipBuilder,
    format_traffic
)


class EndpointTooltipTests(unittest.TestCase):

    def setUp(self):

        self.builder = EndpointTooltipBuilder()

        self.graph = nx.DiGraph()

        self.address = "192.0.2.1"

        self.graph.add_node(
            self.address,
            ip_version=4,
            address_scope="private",
            sent_packets=120,
            received_packets=240,
            sent_bytes=1500,
            received_bytes=2500000,
            first_seen="2026-12-30T10:00:00+00:00",
            last_seen="2026-12-30T10:05:00+00:00"
        )

        self.graph.add_edge(
            self.address,
            "192.0.2.2"
        )

        self.graph.add_edge(
            "192.0.2.2",
            self.address
        )

    def tooltip(self):

        return self.builder.build(
            self.graph,
            self.address
        )

    def test_address(self):
        self.assertIn(self.address, self.tooltip())

    def test_ip_version(self):
        self.assertIn("IPv4", self.tooltip())

    def test_address_scope(self):
        self.assertIn("Private", self.tooltip())

    def test_sent_packets(self):
        self.assertIn("Packets sent: 120", self.tooltip())

    def test_received_packets(self):
        self.assertIn("Packets received: 240", self.tooltip())

    def test_sent_traffic(self):
        self.assertIn("1.50 KB", self.tooltip())

    def test_received_traffic(self):
        self.assertIn("2.50 MB", self.tooltip())

    def test_incoming_links(self):
        self.assertIn("Incoming links: 1", self.tooltip())

    def test_outgoing_links(self):
        self.assertIn("Outgoing links: 1", self.tooltip())

    def test_first_seen(self):
        self.assertIn(
            "2026-12-30T10:00:00+00:00",
            self.tooltip()
        )

    def test_last_seen(self):
        self.assertIn(
            "2026-12-30T10:05:00+00:00",
            self.tooltip()
        )

    def test_missing_endpoint(self):

        with self.assertRaises(ValueError):

            self.builder.build(
                self.graph,
                "198.51.100.1"
            )

    def test_invalid_graph(self):

        with self.assertRaises(TypeError):

            self.builder.build(
                nx.Graph(),
                self.address
            )

    def test_multigraph_rejected(self):

        with self.assertRaises(TypeError):

            self.builder.build(
                nx.MultiDiGraph(),
                self.address
            )

    def test_zero_bytes(self):
        self.assertEqual(format_traffic(0), "0 B")

    def test_byte_format(self):
        self.assertEqual(format_traffic(999), "999 B")

    def test_gigabyte_format(self):
        self.assertEqual(format_traffic(10**9), "1.00 GB")

    def test_missing_timestamp(self):

        self.graph.nodes[self.address].pop("first_seen")

        self.assertIn(
            "First seen: Unavailable",
            self.tooltip()
        )

    def test_graph_preservation(self):

        before = dict(self.graph.nodes[self.address])

        self.tooltip()

        self.assertEqual(
            dict(self.graph.nodes[self.address]),
            before
        )

    def test_filtered_relationships(self):

        filtered = self.graph.subgraph(
            [self.address]
        ).copy()

        tooltip = self.builder.build(
            filtered,
            self.address
        )

        self.assertIn("Incoming links: 0", tooltip)
        self.assertIn("Outgoing links: 0", tooltip)
        self.assertIn("Packets sent: 120", tooltip)


if __name__ == "__main__":
    unittest.main()
