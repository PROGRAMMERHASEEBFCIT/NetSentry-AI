"""Regression tests for bounded IDS alert deduplication."""

import unittest

from dataclasses import replace

from ids.eve_reader import EveRecord
from ids.alert_normalizer import AlertNormalizer

from ids.alert_deduplicator import (
    AlertDeduplicator,
    AlertDeduplicationLimitExceeded
)

from tests.alert_normalizer_tester import make_alert_event


class AlertDeduplicatorTests(unittest.TestCase):

    def setUp(self):
        self.alert = AlertNormalizer().normalize(
            EveRecord(1, make_alert_event()),
            "test-evidence"
        )
        self.deduplicator = AlertDeduplicator()

    def test_first_detection_preserved(self):
        self.assertFalse(
            self.deduplicator.is_duplicate(self.alert)
        )

    def test_exact_duplicate(self):
        self.deduplicator.is_duplicate(self.alert)
        self.assertTrue(
            self.deduplicator.is_duplicate(self.alert)
        )

    def test_repeated_packet_different_line(self):
        self.deduplicator.is_duplicate(self.alert)
        duplicate = replace(self.alert, line_number=2)
        self.assertTrue(
            self.deduplicator.is_duplicate(duplicate)
        )

    def test_different_packet_preserved(self):
        self.deduplicator.is_duplicate(self.alert)
        other = replace(self.alert, packet_number=2)
        self.assertFalse(
            self.deduplicator.is_duplicate(other)
        )

    def test_different_signature_preserved(self):
        self.deduplicator.is_duplicate(self.alert)
        other = replace(self.alert, signature_id=1000002)
        self.assertFalse(
            self.deduplicator.is_duplicate(other)
        )

    def test_different_evidence_preserved(self):
        self.deduplicator.is_duplicate(self.alert)
        other = replace(self.alert, evidence_id="other-run")
        self.assertFalse(
            self.deduplicator.is_duplicate(other)
        )

    def test_missing_packet_reference(self):
        first = replace(self.alert, packet_number=None)
        second = replace(first, line_number=2)
        self.assertFalse(
            self.deduplicator.is_duplicate(first)
        )
        self.assertFalse(
            self.deduplicator.is_duplicate(second)
        )
        self.assertTrue(
            self.deduplicator.is_duplicate(first)
        )

    def test_capacity_enforced(self):
        deduplicator = AlertDeduplicator(max_entries=1)
        deduplicator.is_duplicate(self.alert)
        other = replace(self.alert, packet_number=2)
        with self.assertRaises(
            AlertDeduplicationLimitExceeded
        ):
            deduplicator.is_duplicate(other)

    def test_duplicate_at_capacity(self):
        deduplicator = AlertDeduplicator(max_entries=1)
        deduplicator.is_duplicate(self.alert)
        self.assertTrue(
            deduplicator.is_duplicate(self.alert)
        )

    def test_invalid_capacity(self):
        for value in (0, -1, 1_000_001):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    AlertDeduplicator(value)

    def test_invalid_capacity_type(self):
        with self.assertRaises(TypeError):
            AlertDeduplicator(True)

    def test_fingerprint_length(self):
        fingerprint = self.deduplicator.fingerprint(
            self.alert
        )
        self.assertEqual(len(fingerprint), 32)

    def test_fingerprint_deterministic(self):
        self.assertEqual(
            self.deduplicator.fingerprint(self.alert),
            self.deduplicator.fingerprint(self.alert)
        )

    def test_clear_state(self):
        self.deduplicator.is_duplicate(self.alert)
        self.deduplicator.clear()
        self.assertEqual(
            self.deduplicator.tracked_count, 0
        )
        self.assertFalse(
            self.deduplicator.is_duplicate(self.alert)
        )

    def test_invalid_alert_type(self):
        with self.assertRaises(TypeError):
            self.deduplicator.is_duplicate({})


if __name__ == "__main__":
    unittest.main()
