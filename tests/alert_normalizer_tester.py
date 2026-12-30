"""Regression tests for structured IDS alert normalization."""

import json
import unittest

from copy import deepcopy
from datetime import timezone
from dataclasses import FrozenInstanceError

from ids.eve_reader import EveRecord
from ids.alert_model import AlertSeverity
from ids.alert_normalizer import AlertNormalizer
from ids.alert_validators import AlertValidationError
from ids.severity_normalizer import normalize_severity
from ids.timestamp_normalizer import normalize_timestamp


def make_alert_event():
    return {
        "event_type": "alert",
        "timestamp": "2026-12-30T20:00:00+0500",
        "src_ip": "192.0.2.10",
        "dest_ip": "198.51.100.20",
        "src_port": 50000,
        "dest_port": 443,
        "proto": "tcp",
        "app_proto": "TLS",
        "flow_id": 2**64 - 1,
        "pcap_cnt": 1,
        "alert": {
            "signature_id": 1000001,
            "signature": "Controlled Test Alert",
            "severity": 3,
            "rev": 1,
            "category": "Test Classification",
            "action": "allowed"
        }
    }


class AlertNormalizerTests(unittest.TestCase):

    def setUp(self):
        self.normalizer = AlertNormalizer()
        self.event = make_alert_event()

    def normalize(self, event=None):
        return self.normalizer.normalize(
            EveRecord(
                1,
                self.event if event is None else event
            ),
            "test-evidence"
        )

    def test_valid_alert(self):
        alert = self.normalize()
        self.assertEqual(alert.engine, "suricata")
        self.assertEqual(alert.signature_id, 1000001)

    def test_signature_revision(self):
        self.assertEqual(
            self.normalize().signature_revision, 1
        )

    def test_severity_mapping(self):
        cases = {
            1: AlertSeverity.HIGH,
            2: AlertSeverity.MEDIUM,
            3: AlertSeverity.LOW,
            4: AlertSeverity.INFORMATIONAL,
            99: AlertSeverity.UNCLASSIFIED,
            None: AlertSeverity.UNCLASSIFIED
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(
                    normalize_severity(value), expected
                )

    def test_original_severity_preserved(self):
        self.assertEqual(
            self.normalize().original_severity, 3
        )

    def test_unknown_severity_preserved(self):
        self.event["alert"]["severity"] = 99
        alert = self.normalize()
        self.assertEqual(alert.original_severity, 99)
        self.assertEqual(
            alert.severity, AlertSeverity.UNCLASSIFIED
        )

    def test_invalid_severity(self):
        for value in (True, "3", -1, 2**32):
            with self.subTest(value=value):
                with self.assertRaises(AlertValidationError):
                    normalize_severity(value)

    def test_utc_timestamp(self):
        alert = self.normalize()
        self.assertEqual(alert.timestamp.tzinfo, timezone.utc)
        self.assertEqual(
            alert.timestamp.isoformat(),
            "2026-12-30T15:00:00+00:00"
        )

    def test_equivalent_timestamps(self):
        values = (
            "2026-12-30T15:00:00Z",
            "2026-12-30T20:00:00+0500",
            "2026-12-30T16:00:00+01:00"
        )
        expected = normalize_timestamp(values[0])
        for value in values:
            self.assertEqual(
                normalize_timestamp(value), expected
            )

    def test_invalid_timestamps(self):
        values = (
            None,
            "invalid",
            "2026-12-30T15:00:00",
            "2026-02-30T15:00:00Z"
        )
        for value in values:
            with self.subTest(value=value):
                with self.assertRaises(AlertValidationError):
                    normalize_timestamp(value)

    def test_ipv4(self):
        self.assertEqual(
            self.normalize().source_ip, "192.0.2.10"
        )

    def test_ipv6_normalization(self):
        self.event["src_ip"] = "2001:0db8:0:0:0:0:0:1"
        self.assertEqual(
            self.normalize().source_ip, "2001:db8::1"
        )

    def test_invalid_addresses(self):
        for value in ("invalid", "fe80::1%eth0", 123):
            with self.subTest(value=value):
                self.event["src_ip"] = value
                with self.assertRaises(AlertValidationError):
                    self.normalize()

    def test_ports(self):
        alert = self.normalize()
        self.assertEqual(alert.source_port, 50000)
        self.assertEqual(alert.destination_port, 443)

    def test_optional_ports(self):
        self.event.pop("src_port")
        self.event.pop("dest_port")
        alert = self.normalize()
        self.assertIsNone(alert.source_port)
        self.assertIsNone(alert.destination_port)

    def test_invalid_ports(self):
        for value in (-1, 65536, True, "443"):
            with self.subTest(value=value):
                self.event["dest_port"] = value
                with self.assertRaises(AlertValidationError):
                    self.normalize()

    def test_uint64_flow_identifier(self):
        self.assertEqual(
            self.normalize().flow_id,
            "18446744073709551615"
        )

    def test_invalid_flow_identifiers(self):
        for value in (-1, 2**64, True, "123"):
            with self.subTest(value=value):
                self.event["flow_id"] = value
                with self.assertRaises(AlertValidationError):
                    self.normalize()

    def test_protocol_normalization(self):
        alert = self.normalize()
        self.assertEqual(alert.protocol, "TCP")
        self.assertEqual(alert.application_protocol, "tls")

    def test_evidence_references(self):
        alert = self.normalize()
        self.assertEqual(alert.evidence_id, "test-evidence")
        self.assertEqual(alert.line_number, 1)
        self.assertEqual(alert.packet_number, 1)

    def test_invalid_signature_identifiers(self):
        for value in (0, -1, True, None, 2**32):
            with self.subTest(value=value):
                self.event["alert"]["signature_id"] = value
                with self.assertRaises(AlertValidationError):
                    self.normalize()

    def test_invalid_signature_text(self):
        values = (
            "",
            None,
            123,
            "x" * 2049,
            "invalid\x00text",
            "invalid\ud800text"
        )
        for value in values:
            with self.subTest(value=repr(value)):
                self.event["alert"]["signature"] = value
                with self.assertRaises(AlertValidationError):
                    self.normalize()

    def test_missing_alert_object(self):
        self.event.pop("alert")
        with self.assertRaises(AlertValidationError):
            self.normalize()

    def test_non_alert_event(self):
        self.event["event_type"] = "flow"
        with self.assertRaises(AlertValidationError):
            self.normalize()

    def test_serialization(self):
        alert = self.normalize()
        result = json.loads(json.dumps(alert.to_dict()))
        self.assertEqual(result["severity"], "low")
        self.assertEqual(result["flow_id"], alert.flow_id)

    def test_immutable_alert(self):
        alert = self.normalize()
        with self.assertRaises(FrozenInstanceError):
            alert.signature_id = 999

    def test_original_evidence_unchanged(self):
        original = deepcopy(self.event)
        self.normalize()
        self.assertEqual(self.event, original)

    def test_invalid_evidence_identifier(self):
        with self.assertRaises(AlertValidationError):
            self.normalizer.normalize(
                EveRecord(1, self.event), ""
            )

    def test_invalid_line_number(self):
        with self.assertRaises(AlertValidationError):
            self.normalizer.normalize(
                EveRecord(0, self.event), "test"
            )

    def test_action_preserved(self):
        self.assertEqual(self.normalize().action, "allowed")


if __name__ == "__main__":
    unittest.main()
