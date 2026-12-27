"""Regression tests for detection rules and alert deduplication."""

import unittest

from dataclasses import replace

from core.events import EventSeverity

from intelligence.detection_config import DetectionConfig
from intelligence.detection_engine import DetectionEngine
from intelligence.security_features import SecurityFeatures
from intelligence.security_alert import SecurityAlert
from intelligence.alert_deduplicator import AlertDeduplicator

from monitoring.traffic_metrics import TrafficMetrics


class DetectionEngineTests(unittest.TestCase):

    def setUp(self):

        self.engine = DetectionEngine()

    def features(
        self,
        packets=0,
        byte_count=0,
        duration=3,
        tcp=0,
        icmp=0,
        syn=0,
        syn_by_source=(),
        syn_ports_by_pair=()
    ):

        return SecurityFeatures(
            metrics=TrafficMetrics(
                packets,
                byte_count,
                duration
            ),
            tcp_packets=tcp,
            icmp_packets=icmp,
            other_packets=packets - tcp - icmp,
            ipv4_packets=packets,
            initial_syn_packets=syn,
            syn_by_source=syn_by_source,
            syn_ports_by_pair=syn_ports_by_pair
        )

    def rules(self, features):

        return {
            alert.rule_id
            for alert in self.engine.evaluate(features)
        }

    def test_empty_window(self):

        self.assertEqual(
            self.rules(self.features()),
            set()
        )

    def test_normal_traffic(self):

        self.assertEqual(
            self.rules(
                self.features(
                    packets=100,
                    byte_count=10000
                )
            ),
            set()
        )

    def test_high_packet_rate(self):

        self.assertIn(
            "NS-001",
            self.rules(
                self.features(
                    packets=3000,
                    byte_count=300000
                )
            )
        )

    def test_packet_rate_below_threshold(self):

        self.assertNotIn(
            "NS-001",
            self.rules(
                self.features(
                    packets=2999,
                    byte_count=299900
                )
            )
        )

    def test_high_bandwidth(self):

        self.assertIn(
            "NS-002",
            self.rules(
                self.features(
                    packets=15000,
                    byte_count=20000000
                )
            )
        )

    def test_port_scan(self):

        features = self.features(
            packets=20,
            byte_count=1080,
            tcp=20,
            syn=20,
            syn_by_source=(
                ("192.0.2.10", 20),
            ),
            syn_ports_by_pair=(
                ("192.0.2.10", "192.0.2.20", 20),
            )
        )

        self.assertIn("NS-003", self.rules(features))

    def test_high_icmp_rate(self):

        self.assertIn(
            "NS-004",
            self.rules(
                self.features(
                    packets=300,
                    byte_count=30000,
                    icmp=300
                )
            )
        )

    def test_high_syn_rate(self):

        self.assertIn(
            "NS-005",
            self.rules(
                self.features(
                    packets=300,
                    byte_count=16200,
                    tcp=300,
                    syn=300,
                    syn_by_source=(
                        ("192.0.2.10", 300),
                    )
                )
            )
        )

    def test_short_window(self):

        self.assertNotIn(
            "NS-001",
            self.rules(
                self.features(
                    packets=1000,
                    byte_count=100000,
                    duration=0.5
                )
            )
        )

    def test_custom_threshold(self):

        self.engine = DetectionEngine(
            DetectionConfig(high_packet_rate=10)
        )

        self.assertIn(
            "NS-001",
            self.rules(
                self.features(
                    packets=30,
                    byte_count=3000
                )
            )
        )


class DetectionConfigTests(unittest.TestCase):

    def test_default_configuration(self):

        config = DetectionConfig()

        self.assertEqual(config.port_scan_threshold, 20)
        self.assertEqual(config.cooldown_seconds, 30)

    def test_negative_threshold(self):

        with self.assertRaises(ValueError):

            DetectionConfig(high_packet_rate=-1)

    def test_zero_threshold(self):

        with self.assertRaises(ValueError):

            DetectionConfig(high_icmp_rate=0)

    def test_infinite_threshold(self):

        with self.assertRaises(ValueError):

            DetectionConfig(
                high_bandwidth_mbps=float("inf")
            )

    def test_nan_threshold(self):

        with self.assertRaises(ValueError):

            DetectionConfig(
                high_syn_rate=float("nan")
            )

    def test_boolean_threshold(self):

        with self.assertRaises(ValueError):

            DetectionConfig(high_packet_rate=True)

    def test_invalid_port_threshold(self):

        with self.assertRaises(ValueError):

            DetectionConfig(port_scan_threshold=1)


class AlertValidationTests(unittest.TestCase):

    def setUp(self):

        self.alert = SecurityAlert(
            rule_id="NS-003",
            title="Potential port scanning",
            severity=EventSeverity.MEDIUM,
            description="Synthetic test finding.",
            observed_value=25,
            threshold=20,
            unit="distinct ports",
            source="192.0.2.10",
            destination="192.0.2.20"
        )

    def test_valid_alert(self):

        self.assertEqual(
            self.alert.to_dict()["severity"],
            "medium"
        )

    def test_invalid_severity(self):

        with self.assertRaises(TypeError):

            replace(self.alert, severity="medium")

    def test_below_threshold(self):

        with self.assertRaises(ValueError):

            replace(self.alert, observed_value=19)

    def test_zero_threshold(self):

        with self.assertRaises(ValueError):

            replace(self.alert, threshold=0)

    def test_invalid_endpoint(self):

        with self.assertRaises(ValueError):

            replace(self.alert, source="invalid")

    def test_ipv6_normalization(self):

        alert = replace(
            self.alert,
            source="2001:0db8:0:0:0:0:0:1"
        )

        self.assertEqual(alert.source, "2001:db8::1")

    def test_assessment_classification(self):

        self.assertEqual(
            self.alert.to_dict()["assessment"],
            "potentially_suspicious"
        )


class AlertDeduplicationTests(unittest.TestCase):

    def setUp(self):

        self.filter = AlertDeduplicator(
            cooldown_seconds=30,
            capacity=3
        )

        self.alert = SecurityAlert(
            rule_id="NS-003",
            title="Potential port scanning",
            severity=EventSeverity.MEDIUM,
            description="Synthetic test finding.",
            observed_value=25,
            threshold=20,
            unit="distinct ports",
            source="192.0.2.10",
            destination="192.0.2.20"
        )

    def test_first_alert_accepted(self):

        self.assertTrue(
            self.filter.allow(self.alert, 0)
        )

    def test_duplicate_suppressed(self):

        self.filter.allow(self.alert, 0)

        self.assertFalse(
            self.filter.allow(self.alert, 1)
        )

    def test_cooldown_boundary(self):

        self.filter.allow(self.alert, 0)

        self.assertFalse(
            self.filter.allow(self.alert, 29)
        )

        self.assertTrue(
            self.filter.allow(self.alert, 30)
        )

    def test_different_endpoint(self):

        self.filter.allow(self.alert, 0)

        other = replace(
            self.alert,
            source="192.0.2.11"
        )

        self.assertTrue(
            self.filter.allow(other, 1)
        )

    def test_different_rule(self):

        self.filter.allow(self.alert, 0)

        other = replace(
            self.alert,
            rule_id="NS-005"
        )

        self.assertTrue(
            self.filter.allow(other, 1)
        )

    def test_capacity_limit(self):

        for index in range(1, 11):

            alert = replace(
                self.alert,
                source=f"192.0.2.{index}"
            )

            self.filter.allow(alert, index)

        stats = self.filter.statistics()

        self.assertEqual(stats["tracked_fingerprints"], 3)
        self.assertEqual(stats["accepted"], 10)
        self.assertEqual(stats["evicted"], 7)

    def test_backwards_timestamp(self):

        self.filter.allow(self.alert, 10)

        with self.assertRaises(ValueError):

            self.filter.allow(self.alert, 5)

    def test_invalid_timestamp(self):

        with self.assertRaises(ValueError):

            self.filter.allow(self.alert, -1)

    def test_invalid_capacity(self):

        with self.assertRaises(ValueError):

            AlertDeduplicator(capacity=0)

    def test_reset(self):

        self.filter.allow(self.alert, 10)

        self.filter.clear()

        stats = self.filter.statistics()

        self.assertEqual(stats["accepted"], 0)
        self.assertEqual(stats["suppressed"], 0)
        self.assertEqual(stats["tracked_fingerprints"], 0)

        self.assertTrue(
            self.filter.allow(self.alert, 0)
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
