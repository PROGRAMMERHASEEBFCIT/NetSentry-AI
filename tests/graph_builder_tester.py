"""Regression tests for the persistent topology graph builder."""

import unittest
from unittest.mock import patch

import networkx as nx

from topology.graph_builder import TopologyGraphBuilder
from topology.topology_limits import TopologyLimits


class GraphBuilderTests(unittest.TestCase):

    def setUp(self):

        self.run_record = {
            "run_id": 1,
            "status": "stopped"
        }

        self.endpoints = [
            self.make_endpoint("192.0.2.1", 300),
            self.make_endpoint("192.0.2.2", 200),
            self.make_endpoint("192.0.2.3", 100)
        ]

        self.connections = [
            self.make_connection(
                "192.0.2.1", "192.0.2.2", 2, 200
            ),
            self.make_connection(
                "192.0.2.2", "192.0.2.1", 1, 100
            ),
            self.make_connection(
                "192.0.2.1", "192.0.2.3", 1, 100
            )
        ]

        self.summary = {
            "endpoint_count": 3,
            "connection_count": 3,
            "mapped_packets": 4,
            "mapped_bytes": 400,
            "window_coverage_percent": 100.0,
            "overall_packet_coverage_percent": 100.0
        }

    @staticmethod
    def make_endpoint(address, byte_count):

        return {
            "address": address,
            "ip_version": 6 if ":" in address else 4,
            "address_scope": "private",
            "first_seen": "2026-01-01T00:00:00+00:00",
            "last_seen": "2026-01-01T00:00:05+00:00",
            "sent_packets": 1,
            "received_packets": 1,
            "sent_bytes": byte_count,
            "received_bytes": 0
        }

    @staticmethod
    def make_connection(source, destination, packets, size):

        return {
            "source": source,
            "destination": destination,
            "packet_count": packets,
            "byte_count": size,
            "tcp_packets": packets,
            "udp_packets": 0,
            "icmp_packets": 0,
            "other_packets": 0,
            "first_seen": "2026-01-01T00:00:00+00:00",
            "last_seen": "2026-01-01T00:00:05+00:00"
        }

    def make_snapshot(self, run_id, limits):

        if self.run_record is None:

            raise ValueError(
                "Monitoring run does not exist."
            )

        if self.run_record["status"] == "running":

            raise ValueError(
                "Select a completed monitoring run."
            )

        endpoints = self.endpoints[
            :limits.max_visual_endpoints
        ]

        addresses = {
            endpoint["address"]
            for endpoint in endpoints
        }

        connections = [
            edge
            for edge in self.connections
            if edge["source"] in addresses
            and edge["destination"] in addresses
        ]

        connections = sorted(
            connections,
            key=lambda edge: (
                -edge["byte_count"],
                edge["source"],
                edge["destination"]
            )
        )[:limits.max_visual_connections]

        return {
            "run": self.run_record,
            "summary": self.summary,
            "endpoints": endpoints,
            "connections": connections
        }

    def build(self, limits=None):

        with patch(
            "topology.graph_builder.topology_repository.get_graph_snapshot",
            side_effect=self.make_snapshot
        ):

            return TopologyGraphBuilder(limits).build(1)

    def test_directed_graph(self):

        self.assertTrue(self.build().is_directed())

    def test_endpoint_count(self):

        self.assertEqual(self.build().number_of_nodes(), 3)

    def test_connection_count(self):

        self.assertEqual(self.build().number_of_edges(), 3)

    def test_bidirectional_relationships(self):

        graph = self.build()

        self.assertTrue(
            graph.has_edge("192.0.2.1", "192.0.2.2")
        )

        self.assertTrue(
            graph.has_edge("192.0.2.2", "192.0.2.1")
        )

    def test_packet_accounting(self):

        self.assertEqual(
            self.build().graph["displayed_packets"], 4
        )

    def test_byte_accounting(self):

        self.assertEqual(
            self.build().graph["displayed_bytes"], 400
        )

    def test_complete_coverage(self):

        self.assertEqual(
            self.build().graph["displayed_packet_percent"],
            100.0
        )

    def test_endpoint_limit(self):

        graph = self.build(
            TopologyLimits(max_visual_endpoints=2)
        )

        self.assertEqual(graph.number_of_nodes(), 2)
        self.assertEqual(graph.graph["omitted_endpoints"], 1)

    def test_connection_limit(self):

        graph = self.build(
            TopologyLimits(max_visual_connections=1)
        )

        self.assertEqual(graph.number_of_edges(), 1)
        self.assertEqual(graph.graph["omitted_connections"], 2)

    def test_no_dangling_edges(self):

        graph = self.build(
            TopologyLimits(max_visual_endpoints=1)
        )

        self.assertEqual(graph.number_of_edges(), 0)

    def test_truncation_reported(self):

        graph = self.build(
            TopologyLimits(max_visual_endpoints=2)
        )

        self.assertTrue(graph.graph["truncated"])

    def test_complete_graph_not_truncated(self):

        self.assertFalse(self.build().graph["truncated"])

    def test_empty_graph(self):

        self.endpoints = []
        self.connections = []

        self.summary.update({
            "endpoint_count": 0,
            "connection_count": 0,
            "mapped_packets": 0,
            "mapped_bytes": 0
        })

        graph = self.build()

        self.assertEqual(graph.number_of_nodes(), 0)
        self.assertEqual(graph.number_of_edges(), 0)
        self.assertEqual(
            graph.graph["displayed_packet_percent"], 0.0
        )

    def test_missing_run(self):

        self.run_record = None

        with self.assertRaises(ValueError):
            self.build()

    def test_active_run_rejected(self):

        self.run_record["status"] = "running"

        with self.assertRaises(ValueError):
            self.build()

    def test_invalid_run_ids(self):

        builder = TopologyGraphBuilder()

        for value in (0, -1, True, "1", None, 1.5):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):
                    builder.build(value)

    def test_invalid_limits(self):

        with self.assertRaises(TypeError):
            TopologyGraphBuilder("invalid")

    def test_frozen_structure(self):

        graph = self.build()

        self.assertTrue(nx.is_frozen(graph))

        with self.assertRaises(nx.NetworkXError):
            graph.add_node("unexpected")

    def test_protocol_attributes(self):

        graph = self.build()

        edge = graph.edges["192.0.2.1", "192.0.2.2"]

        self.assertEqual(edge["tcp_packets"], 2)
        self.assertEqual(edge["udp_packets"], 0)

    def test_ipv6_endpoint(self):

        self.endpoints = [
            self.make_endpoint("2001:db8::1", 100)
        ]

        self.connections = []

        self.summary.update({
            "endpoint_count": 1,
            "connection_count": 0,
            "mapped_packets": 0,
            "mapped_bytes": 0
        })

        graph = self.build()

        self.assertEqual(
            graph.nodes["2001:db8::1"]["ip_version"], 6
        )

    def test_self_connection(self):

        self.endpoints = self.endpoints[:1]

        self.connections = [
            self.make_connection(
                "192.0.2.1", "192.0.2.1", 1, 100
            )
        ]

        self.summary.update({
            "endpoint_count": 1,
            "connection_count": 1,
            "mapped_packets": 1,
            "mapped_bytes": 100
        })

        graph = self.build()

        self.assertTrue(
            graph.has_edge("192.0.2.1", "192.0.2.1")
        )

    def test_coverage_preserved(self):

        self.summary["overall_packet_coverage_percent"] = 98.5

        graph = self.build()

        self.assertEqual(
            graph.graph["overall_packet_coverage_percent"],
            98.5
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
