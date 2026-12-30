"""Regression tests for EVE event classification."""

import unittest

from ids.eve_reader import EveRecord

from ids.event_classifier import (
    EventClassifier,
    EventCategory
)


class EventClassifierTests(unittest.TestCase):

    def setUp(self):
        self.classifier = EventClassifier()

    def classify(self, event):
        return self.classifier.classify(
            EveRecord(1, event)
        )

    def test_security_alert(self):
        self.assertEqual(
            self.classify({"event_type": "alert"}).category,
            EventCategory.SECURITY_ALERT
        )

    def test_protocol_anomaly(self):
        self.assertEqual(
            self.classify({"event_type": "anomaly"}).category,
            EventCategory.PROTOCOL_ANOMALY
        )

    def test_network_activity(self):
        for value in ("flow", "netflow"):
            with self.subTest(value=value):
                self.assertEqual(
                    self.classify({"event_type": value}).category,
                    EventCategory.NETWORK_ACTIVITY
                )

    def test_protocol_activity(self):
        protocols = (
            "dns", "http", "http2", "tls", "ssh",
            "dhcp", "smtp", "ftp", "smb", "quic", "mqtt"
        )
        for value in protocols:
            with self.subTest(value=value):
                self.assertEqual(
                    self.classify({"event_type": value}).category,
                    EventCategory.PROTOCOL_ACTIVITY
                )

    def test_file_activity(self):
        self.assertEqual(
            self.classify({"event_type": "fileinfo"}).category,
            EventCategory.FILE_ACTIVITY
        )

    def test_engine_telemetry(self):
        self.assertEqual(
            self.classify({"event_type": "stats"}).category,
            EventCategory.ENGINE_TELEMETRY
        )

    def test_unknown_event(self):
        self.assertEqual(
            self.classify({"event_type": "future_event"}).category,
            EventCategory.UNKNOWN
        )

    def test_missing_event_type(self):
        self.assertEqual(
            self.classify({}).category,
            EventCategory.INVALID
        )

    def test_invalid_event_types(self):
        for value in (None, 123, [], {}, True, "", "   "):
            with self.subTest(value=value):
                self.assertEqual(
                    self.classify({"event_type": value}).category,
                    EventCategory.INVALID
                )

    def test_original_record_preserved(self):
        record = EveRecord(7, {"event_type": "alert"})
        result = self.classifier.classify(record)
        self.assertIs(result.record, record)
        self.assertEqual(result.record.line_number, 7)

    def test_invalid_record_type(self):
        with self.assertRaises(TypeError):
            self.classifier.classify({})


if __name__ == "__main__":
    unittest.main()
