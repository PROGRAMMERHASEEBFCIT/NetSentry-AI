"""Tests for communication relationship intelligence."""

import unittest

import networkx as nx

from topology.communication_intelligence import (
    CommunicationIntelligence
)


class CommunicationIntelligenceTests(unittest.TestCase):

    def setUp(self):

        self.engine = CommunicationIntelligence()

        self.graph = nx.DiGraph()

        self.a = "192.0.2.1"
        self.b = "192.0.2.2"
        self.c = "192.0.2.3"

        self.add_edge(self.a, self.b, 10, 1000, 10, 0)
        self.add_edge(self.b, self.a, 20, 3000, 0, 20)
        self.add_edge(self.b, self.c, 30, 5000, 15, 15)

    def add_edge(
        self, source, destination,
        packets, traffic, tcp, udp
    ):

        self.graph.add_edge(
            source,
            destination,
            packet_count=packets,
            byte_count=traffic,
            tcp_packets=tcp,
            udp_packets=udp,
            icmp_packets=0,
            other_packets=0
        )

    def test_all_relationships(self):

        self.assertEqual(
            len(self.engine.build(self.graph)), 3
        )

    def test_traffic_sorting(self):

        records = self.engine.build(self.graph)

        self.assertEqual(
            [r["byte_count"] for r in records],
            [5000, 3000, 1000]
        )

    def test_endpoint_relationships(self):

        records = self.engine.build(
            self.graph, self.a
        )

        self.assertEqual(len(records), 2)

    def test_incoming_direction(self):

        records = self.engine.build(
            self.graph, self.a
        )

        self.assertEqual(
            records[0]["direction"], "Incoming"
        )

    def test_outgoing_direction(self):

        records = self.engine.build(
            self.graph, self.a
        )

        self.assertEqual(
            records[1]["direction"], "Outgoing"
        )

    def test_tcp_protocol(self):

        records = self.engine.build(self.graph)

        self.assertEqual(
            records[2]["dominant_protocol"], "TCP"
        )

    def test_udp_protocol(self):

        records = self.engine.build(self.graph)

        self.assertEqual(
            records[1]["dominant_protocol"], "UDP"
        )

    def test_mixed_protocol(self):

        records = self.engine.build(self.graph)

        self.assertEqual(
            records[0]["dominant_protocol"], "Mixed"
        )

    def test_average_packet_size(self):

        records = self.engine.build(self.graph)

        self.assertEqual(
            records[2]["average_packet_size"], 100.0
        )

    def test_empty_graph(self):

        self.assertEqual(
            self.engine.build(nx.DiGraph()), []
        )

    def test_invalid_graph(self):

        with self.assertRaises(TypeError):

            self.engine.build(nx.Graph())

    def test_multigraph_rejected(self):

        with self.assertRaises(TypeError):

            self.engine.build(nx.MultiDiGraph())

    def test_unknown_endpoint(self):

        with self.assertRaises(ValueError):

            self.engine.build(
                self.graph, "198.51.100.1"
            )

    def test_filtered_relationships(self):

        filtered = self.graph.subgraph(
            [self.a, self.b]
        )

        self.assertEqual(
            len(self.engine.build(filtered)), 2
        )

    def test_graph_preservation(self):

        before = list(self.graph.edges(data=True))

        self.engine.build(self.graph)

        self.assertEqual(
            list(self.graph.edges(data=True)),
            before
        )

    def test_self_connection(self):

        self.add_edge(
            self.a, self.a, 5, 500, 5, 0
        )

        records = self.engine.build(
            self.graph, self.a
        )

        self.assertIn(
            "Self",
            [r["direction"] for r in records]
        )

    def test_packet_count(self):

        records = self.engine.build(self.graph)

        self.assertEqual(
            records[0]["packet_count"], 30
        )

    def test_source_destination(self):

        records = self.engine.build(self.graph)

        self.assertEqual(
            records[0]["source"], self.b
        )

        self.assertEqual(
            records[0]["destination"], self.c
        )

    def test_default_direction(self):

        records = self.engine.build(self.graph)

        self.assertTrue(all(
            r["direction"] == "Observed"
            for r in records
        ))

    def test_unknown_protocol(self):

        self.assertEqual(
            self.engine.dominant_protocol({
                "tcp_packets": 0,
                "udp_packets": 0,
                "icmp_packets": 0,
                "other_packets": 0
            }),
            "Unknown"
        )


if __name__ == "__main__":
    unittest.main()
