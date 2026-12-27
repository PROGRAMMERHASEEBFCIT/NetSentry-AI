"""Regression tests for live security feature extraction."""

import unittest

from pathlib import Path

from intelligence.feature_extractor import FeatureExtractor
from intelligence.security_features import SecurityFeatures

from monitoring.traffic_metrics import TrafficMetrics
from monitoring.traffic_collector import TrafficCollector


class SecurityFeatureTests(unittest.TestCase):

    def setUp(self):

        self.extractor = FeatureExtractor()

    def make_row(
        self,
        length="54",
        source="192.0.2.10",
        destination="192.0.2.20",
        ipv6_source="",
        ipv6_destination="",
        tcp="443",
        udp="",
        syn="True",
        ack="False",
        icmp="",
        icmpv6=""
    ):

        return ",".join([
            length,
            source,
            destination,
            ipv6_source,
            ipv6_destination,
            tcp,
            udp,
            syn,
            ack,
            icmp,
            icmpv6
        ])

    def parse(self, row):

        return self.extractor.parse_output(
            row,
            duration_seconds=3
        )

    def test_empty_capture(self):

        result = self.parse("")

        self.assertEqual(result.metrics.packet_count, 0)
        self.assertEqual(result.metrics.byte_count, 0)

    def test_tcp_classification(self):

        result = self.parse(self.make_row())

        self.assertEqual(result.tcp_packets, 1)
        self.assertEqual(result.ipv4_packets, 1)

    def test_udp_classification(self):

        result = self.parse(
            self.make_row(
                tcp="",
                udp="53",
                syn="",
                ack=""
            )
        )

        self.assertEqual(result.udp_packets, 1)

    def test_icmp_classification(self):

        result = self.parse(
            self.make_row(
                tcp="",
                syn="",
                ack="",
                icmp="8"
            )
        )

        self.assertEqual(result.icmp_packets, 1)

    def test_ipv6_classification(self):

        result = self.parse(
            self.make_row(
                source="",
                destination="",
                ipv6_source="2001:db8::1",
                ipv6_destination="2001:db8::2"
            )
        )

        self.assertEqual(result.ipv6_packets, 1)

    def test_non_ip_classification(self):

        result = self.parse(
            self.make_row(
                source="",
                destination="",
                tcp="",
                syn="",
                ack=""
            )
        )

        self.assertEqual(result.non_ip_packets, 1)
        self.assertEqual(result.other_packets, 1)

    def test_initial_syn(self):

        result = self.parse(self.make_row())

        self.assertEqual(result.initial_syn_packets, 1)

    def test_syn_ack_excluded(self):

        result = self.parse(
            self.make_row(ack="True")
        )

        self.assertEqual(result.initial_syn_packets, 0)

    def test_missing_ack_excluded(self):

        result = self.parse(
            self.make_row(ack="")
        )

        self.assertEqual(result.initial_syn_packets, 0)

    def test_missing_syn_excluded(self):

        result = self.parse(
            self.make_row(syn="")
        )

        self.assertEqual(result.initial_syn_packets, 0)

    def test_numeric_tcp_flags(self):

        result = self.parse(
            self.make_row(syn="1", ack="0")
        )

        self.assertEqual(result.initial_syn_packets, 1)

    def test_invalid_tcp_flag(self):

        with self.assertRaises(ValueError):

            self.parse(
                self.make_row(syn="invalid")
            )

    def test_negative_frame_length(self):

        with self.assertRaises(ValueError):

            self.parse(
                self.make_row(length="-1")
            )

    def test_invalid_port(self):

        with self.assertRaises(ValueError):

            self.parse(
                self.make_row(tcp="70000")
            )

    def test_invalid_address(self):

        with self.assertRaises(ValueError):

            self.parse(
                self.make_row(source="invalid")
            )

    def test_malformed_row(self):

        with self.assertRaises(ValueError):

            self.parse("54,192.0.2.10")

    def test_unique_endpoints(self):

        row = self.make_row()

        result = self.parse(
            "\n".join([row, row, row])
        )

        self.assertEqual(result.unique_sources, 1)
        self.assertEqual(result.unique_destinations, 1)

    def test_distinct_destination_ports(self):

        rows = [
            self.make_row(tcp="80"),
            self.make_row(tcp="443"),
            self.make_row(tcp="443")
        ]

        result = self.parse("\n".join(rows))

        self.assertEqual(
            result.syn_ports_by_pair,
            (("192.0.2.10", "192.0.2.20", 2),)
        )

    def test_traffic_totals(self):

        result = self.parse(
            "\n".join([
                self.make_row(length="100"),
                self.make_row(length="200")
            ])
        )

        self.assertEqual(result.metrics.packet_count, 2)
        self.assertEqual(result.metrics.byte_count, 300)

    def test_rate_calculation(self):

        result = self.parse(self.make_row())

        self.assertAlmostEqual(
            result.syn_packets_per_second,
            1 / 3
        )

        self.assertAlmostEqual(
            result.bandwidth_mbps,
            54 * 8 / 3 / 1_000_000
        )

    def test_invalid_feature_counts(self):

        with self.assertRaises(ValueError):

            SecurityFeatures(
                metrics=TrafficMetrics(1, 54, 3),
                tcp_packets=-1
            )

    def test_protocol_count_mismatch(self):

        with self.assertRaises(ValueError):

            SecurityFeatures(
                metrics=TrafficMetrics(1, 54, 3),
                ipv4_packets=1
            )

    def test_ip_count_mismatch(self):

        with self.assertRaises(ValueError):

            SecurityFeatures(
                metrics=TrafficMetrics(1, 54, 3),
                tcp_packets=1
            )

    def test_invalid_syn_count(self):

        with self.assertRaises(ValueError):

            SecurityFeatures(
                metrics=TrafficMetrics(1, 54, 3),
                tcp_packets=1,
                ipv4_packets=1,
                initial_syn_packets=2
            )

    def test_capture_compatibility(self):

        root = (
            Path(__file__).resolve().parents[1]
            / "network_capture"
            / "test_captures"
        )

        fixtures = [
            "normal.pcap",
            "high_icmp.pcap",
            "port_scan.pcap"
        ]

        collector = TrafficCollector()

        for filename in fixtures:

            with self.subTest(filename=filename):

                path = root / filename

                self.assertTrue(
                    path.is_file(),
                    f"Missing fixture: {filename}"
                )

                original = collector.analyze(
                    path,
                    duration_seconds=3
                )

                enhanced = self.extractor.analyze(
                    path,
                    duration_seconds=3
                )

                self.assertEqual(
                    original,
                    enhanced.metrics
                )


if __name__ == "__main__":

    unittest.main(verbosity=2)
