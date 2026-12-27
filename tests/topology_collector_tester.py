"""Regression tests for passive network topology discovery."""

import json
import unittest

from core.resource_errors import ResourceLimitExceeded

from monitoring.traffic_metrics import TrafficMetrics

from topology.topology_collector import TopologyCollector
from topology.topology_limits import TopologyLimits


class TopologyCollectorTests(unittest.TestCase):

    A = "192.0.2.1"
    B = "198.51.100.1"
    C = "203.0.113.1"

    def setUp(self):

        self.collector = TopologyCollector()

    def test_initial_state(self):

        self.assertEqual(self.collector.endpoint_count, 0)
        self.assertEqual(self.collector.connection_count, 0)
        self.assertEqual(self.collector.mapped_packets, 0)
        self.assertEqual(self.collector.mapped_bytes, 0)

    def test_single_packet(self):

        self.assertTrue(
            self.collector.observe(
                self.A, self.B, "TCP", 100
            )
        )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(1, 100, 5)
        )

        self.assertEqual(snapshot.endpoint_count, 2)
        self.assertEqual(snapshot.connection_count, 1)
        self.assertEqual(snapshot.mapped_packets, 1)
        self.assertEqual(snapshot.mapped_bytes, 100)

    def test_repeated_connection(self):

        for _ in range(10):

            self.collector.observe(
                self.A, self.B, "TCP", 100
            )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(10, 1000, 5)
        )

        edge = snapshot.get_connection(
            self.A, self.B
        )

        self.assertEqual(edge.packet_count, 10)
        self.assertEqual(edge.byte_count, 1000)
        self.assertEqual(edge.tcp_packets, 10)

    def test_directed_connections(self):

        self.collector.observe(
            self.A, self.B, "TCP", 100
        )

        self.collector.observe(
            self.B, self.A, "TCP", 200
        )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(2, 300, 5)
        )

        self.assertEqual(snapshot.connection_count, 2)

        self.assertEqual(
            snapshot.get_connection(
                self.A, self.B
            ).byte_count,
            100
        )

        self.assertEqual(
            snapshot.get_connection(
                self.B, self.A
            ).byte_count,
            200
        )

    def test_multiple_destinations(self):

        self.collector.observe(
            self.A, self.B, "TCP", 100
        )

        self.collector.observe(
            self.A, self.C, "UDP", 200
        )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(2, 300, 5)
        )

        endpoint = snapshot.get_endpoint(self.A)

        self.assertEqual(snapshot.endpoint_count, 3)
        self.assertEqual(endpoint.sent_packets, 2)
        self.assertEqual(endpoint.sent_bytes, 300)

    def test_protocol_distribution(self):

        for protocol in (
            "TCP", "UDP", "ICMP", "Other"
        ):

            self.collector.observe(
                self.A, self.B, protocol, 100
            )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(4, 400, 5)
        )

        edge = snapshot.get_connection(
            self.A, self.B
        )

        self.assertEqual(edge.tcp_packets, 1)
        self.assertEqual(edge.udp_packets, 1)
        self.assertEqual(edge.icmp_packets, 1)
        self.assertEqual(edge.other_packets, 1)
        self.assertEqual(edge.dominant_protocol, "Mixed")

    def test_ipv6_normalization(self):

        self.collector.observe(
            "2001:0db8:0:0:0:0:0:1",
            "2001:db8::2",
            "TCP",
            100
        )

        self.collector.observe(
            "2001:db8::1",
            "2001:db8::2",
            "TCP",
            200
        )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(2, 300, 5)
        )

        self.assertEqual(snapshot.endpoint_count, 2)
        self.assertEqual(snapshot.connection_count, 1)

        endpoint = snapshot.get_endpoint(
            "2001:db8::1"
        )

        self.assertEqual(endpoint.ip_version, 6)
        self.assertEqual(endpoint.sent_packets, 2)

    def test_mixed_ipv4_ipv6_traffic(self):

        self.collector.observe(
            self.A, self.B, "TCP", 100
        )

        self.collector.observe(
            "2001:db8::1",
            "2001:db8::2",
            "UDP",
            200
        )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(2, 300, 5)
        )

        self.assertEqual(snapshot.endpoint_count, 4)
        self.assertEqual(snapshot.connection_count, 2)

    def test_self_connection(self):

        self.collector.observe(
            self.A, self.A, "TCP", 100
        )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(1, 100, 5)
        )

        endpoint = snapshot.get_endpoint(self.A)

        self.assertEqual(snapshot.endpoint_count, 1)
        self.assertEqual(endpoint.sent_packets, 1)
        self.assertEqual(endpoint.received_packets, 1)
        self.assertEqual(endpoint.total_bytes, 200)
        self.assertEqual(snapshot.mapped_bytes, 100)

    def test_non_ip_packet(self):

        self.assertFalse(
            self.collector.observe(
                "", "", "Other", 100
            )
        )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(1, 100, 5)
        )

        self.assertEqual(snapshot.endpoint_count, 0)
        self.assertEqual(snapshot.unmapped_packets, 1)
        self.assertEqual(snapshot.unmapped_bytes, 100)

    def test_incomplete_ip_pair(self):

        self.assertFalse(
            self.collector.observe(
                self.A, "", "TCP", 100
            )
        )

        self.assertFalse(
            self.collector.observe(
                "", self.B, "TCP", 100
            )
        )

        self.assertEqual(self.collector.endpoint_count, 0)

    def test_partial_mapping_coverage(self):

        self.collector.observe(
            self.A, self.B, "TCP", 100
        )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(2, 200, 5)
        )

        self.assertEqual(
            snapshot.packet_coverage_percent,
            50.0
        )

    def test_empty_snapshot(self):

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(0, 0, 5)
        )

        self.assertEqual(snapshot.endpoint_count, 0)
        self.assertEqual(snapshot.connection_count, 0)
        self.assertEqual(snapshot.mapped_packets, 0)

    def test_zero_byte_packet(self):

        self.collector.observe(
            self.A, self.B, "TCP", 0
        )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(1, 0, 5)
        )

        self.assertEqual(snapshot.mapped_packets, 1)
        self.assertEqual(snapshot.mapped_bytes, 0)

    def test_negative_bytes_rejected(self):

        with self.assertRaises(ValueError):

            self.collector.observe(
                self.A, self.B, "TCP", -1
            )

    def test_boolean_bytes_rejected(self):

        with self.assertRaises(ValueError):

            self.collector.observe(
                self.A, self.B, "TCP", True
            )

    def test_invalid_protocol_rejected(self):

        with self.assertRaises(ValueError):

            self.collector.observe(
                self.A, self.B, "INVALID", 100
            )

    def test_invalid_address_rejected(self):

        with self.assertRaises(ValueError):

            self.collector.observe(
                "invalid-address",
                self.B,
                "TCP",
                100
            )

    def test_cross_version_pair_rejected(self):

        with self.assertRaises(ValueError):

            self.collector.observe(
                self.A,
                "2001:db8::1",
                "TCP",
                100
            )

    def test_endpoint_capacity_and_recovery(self):

        collector = TopologyCollector(
            TopologyLimits(max_endpoints=2)
        )

        collector.observe(
            self.A, self.B, "TCP", 100
        )

        with self.assertRaises(ResourceLimitExceeded):

            collector.observe(
                self.A, self.C, "TCP", 200
            )

        self.assertEqual(collector.endpoint_count, 2)
        self.assertEqual(collector.connection_count, 1)
        self.assertEqual(collector.mapped_packets, 1)
        self.assertEqual(collector.mapped_bytes, 100)

        collector.observe(
            self.A, self.B, "TCP", 100
        )

        self.assertEqual(collector.mapped_packets, 2)

    def test_connection_capacity_and_recovery(self):

        collector = TopologyCollector(
            TopologyLimits(max_connections=1)
        )

        collector.observe(
            self.A, self.B, "TCP", 100
        )

        with self.assertRaises(ResourceLimitExceeded):

            collector.observe(
                self.B, self.C, "UDP", 200
            )

        self.assertEqual(collector.endpoint_count, 2)
        self.assertEqual(collector.connection_count, 1)
        self.assertEqual(collector.mapped_packets, 1)
        self.assertEqual(collector.mapped_bytes, 100)

        collector.observe(
            self.A, self.B, "TCP", 100
        )

        self.assertEqual(collector.mapped_packets, 2)

    def test_snapshot_independence(self):

        self.collector.observe(
            self.A, self.B, "TCP", 100
        )

        first = self.collector.build_snapshot(
            TrafficMetrics(1, 100, 5)
        )

        self.collector.observe(
            self.A, self.B, "TCP", 200
        )

        second = self.collector.build_snapshot(
            TrafficMetrics(2, 300, 5)
        )

        self.assertEqual(first.mapped_packets, 1)
        self.assertEqual(first.mapped_bytes, 100)

        self.assertEqual(second.mapped_packets, 2)
        self.assertEqual(second.mapped_bytes, 300)

    def test_inconsistent_metrics_rejected(self):

        self.collector.observe(
            self.A, self.B, "TCP", 100
        )

        with self.assertRaises(ValueError):

            self.collector.build_snapshot(
                TrafficMetrics(0, 0, 5)
            )

    def test_json_serialization(self):

        self.collector.observe(
            self.A, self.B, "TCP", 100
        )

        snapshot = self.collector.build_snapshot(
            TrafficMetrics(1, 100, 5)
        )

        serialized = json.dumps(
            snapshot.to_dict(),
            allow_nan=False
        )

        restored = json.loads(serialized)

        self.assertEqual(restored["endpoint_count"], 2)
        self.assertEqual(restored["connection_count"], 1)


if __name__ == "__main__":

    unittest.main(verbosity=2)
