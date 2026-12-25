"""Automated internal event model tests."""

import json
import unittest

from dataclasses import FrozenInstanceError

from core.events import (
    NetworkEvent,
    EventType,
    EventSeverity
)


class EventModelTests(unittest.TestCase):

    def create_event(self):

        return NetworkEvent.create(
            event_type=EventType.TRAFFIC_METRIC,
            source="test_monitor",
            payload={"packets": 100},
            run_id=1
        )

    def test_event_creation(self):

        event = self.create_event()

        self.assertEqual(
            event.event_type,
            EventType.TRAFFIC_METRIC
        )

        self.assertEqual(
            event.payload["packets"],
            100
        )

    def test_unique_event_ids(self):

        first = self.create_event()
        second = self.create_event()

        self.assertNotEqual(
            first.event_id,
            second.event_id
        )

    def test_default_severity(self):

        event = self.create_event()

        self.assertEqual(
            event.severity,
            EventSeverity.INFORMATIONAL
        )

    def test_immutable_event(self):

        event = self.create_event()

        with self.assertRaises(
            FrozenInstanceError
        ):
            event.source = "modified"

    def test_payload_isolation(self):

        original = {
            "packets": 100,
            "nested": {"bytes": 5000}
        }

        event = NetworkEvent.create(
            EventType.TRAFFIC_METRIC,
            "test_monitor",
            original
        )

        original["nested"]["bytes"] = 0

        copy = event.payload
        copy["packets"] = 999
        copy["nested"]["bytes"] = 999

        self.assertEqual(
            event.payload["packets"],
            100
        )

        self.assertEqual(
            event.payload["nested"]["bytes"],
            5000
        )

    def test_invalid_event_type(self):

        with self.assertRaises(TypeError):

            NetworkEvent.create(
                "invalid",
                "test_monitor"
            )

    def test_invalid_severity(self):

        with self.assertRaises(TypeError):

            NetworkEvent.create(
                EventType.SECURITY_ALERT,
                "test_monitor",
                severity="unknown"
            )

    def test_empty_source(self):

        with self.assertRaises(ValueError):

            NetworkEvent.create(
                EventType.SYSTEM_ERROR,
                ""
            )

    def test_invalid_run_id(self):

        for invalid in [-1, 0, True, "1"]:

            with self.subTest(run_id=invalid):

                with self.assertRaises(ValueError):

                    NetworkEvent.create(
                        EventType.TRAFFIC_METRIC,
                        "test_monitor",
                        run_id=invalid
                    )

    def test_invalid_payload(self):

        with self.assertRaises(TypeError):

            NetworkEvent.create(
                EventType.TRAFFIC_METRIC,
                "test_monitor",
                payload=[1, 2, 3]
            )

    def test_json_serialization(self):

        event = self.create_event()

        serialized = json.dumps(
            event.to_dict()
        )

        restored = json.loads(serialized)

        self.assertEqual(
            restored["event_id"],
            event.event_id
        )

        self.assertEqual(
            restored["payload"]["packets"],
            100
        )

    def test_nonfinite_payload_rejection(self):

        with self.assertRaises(ValueError):

            NetworkEvent.create(
                EventType.TRAFFIC_METRIC,
                "test_monitor",
                payload={"rate": float("nan")}
            )

    def test_timestamp_normalization(self):

        event = NetworkEvent(
            event_type=EventType.STATE_CHANGED,
            source="state_manager",
            timestamp="2026-12-25T19:30:00+05:00"
        )

        self.assertEqual(
            event.timestamp,
            "2026-12-25T14:30:00.000000+00:00"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
