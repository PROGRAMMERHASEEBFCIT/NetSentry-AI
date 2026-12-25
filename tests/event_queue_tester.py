"""Automated bounded event queue tests."""

import unittest

from concurrent.futures import ThreadPoolExecutor

from core.events import NetworkEvent, EventType

from core.event_queue import (
    BoundedEventQueue,
    MAX_EVENT_BYTES
)


class EventQueueTests(unittest.TestCase):

    def setUp(self):

        self.queue = BoundedEventQueue(capacity=3)

    def create_event(self, number=1):

        return NetworkEvent.create(
            EventType.TRAFFIC_METRIC,
            "test_monitor",
            payload={"sequence": number}
        )

    def test_initial_queue(self):

        self.assertEqual(len(self.queue), 0)

    def test_publish_event(self):

        self.assertTrue(
            self.queue.publish(self.create_event())
        )

        self.assertEqual(len(self.queue), 1)

    def test_consume_event(self):

        event = self.create_event()

        self.queue.publish(event)

        self.assertEqual(
            self.queue.consume(),
            event
        )

    def test_empty_queue(self):

        self.assertIsNone(
            self.queue.consume()
        )

    def test_fifo_order(self):

        for number in range(3):

            self.queue.publish(
                self.create_event(number)
            )

        results = [
            self.queue.consume().payload["sequence"]
            for _ in range(3)
        ]

        self.assertEqual(results, [0, 1, 2])

    def test_capacity_limit(self):

        for number in range(3):

            self.assertTrue(
                self.queue.publish(
                    self.create_event(number)
                )
            )

        self.assertFalse(
            self.queue.publish(
                self.create_event(4)
            )
        )

        self.assertEqual(len(self.queue), 3)

    def test_rejected_event_tracking(self):

        for number in range(5):

            self.queue.publish(
                self.create_event(number)
            )

        stats = self.queue.statistics()

        self.assertEqual(stats["published"], 3)
        self.assertEqual(stats["rejected"], 2)

    def test_batch_drain(self):

        for number in range(3):

            self.queue.publish(
                self.create_event(number)
            )

        events = self.queue.drain(limit=2)

        self.assertEqual(len(events), 2)
        self.assertEqual(len(self.queue), 1)

        self.assertEqual(
            [e.payload["sequence"] for e in events],
            [0, 1]
        )

    def test_high_watermark(self):

        for number in range(3):

            self.queue.publish(
                self.create_event(number)
            )

        self.queue.drain()

        self.assertEqual(
            self.queue.statistics()["high_watermark"],
            3
        )

    def test_invalid_capacity(self):

        for invalid in [0, -1, True, "10"]:

            with self.subTest(capacity=invalid):

                with self.assertRaises(ValueError):

                    BoundedEventQueue(invalid)

    def test_invalid_event(self):

        with self.assertRaises(TypeError):

            self.queue.publish({"packets": 100})

    def test_invalid_drain_limit(self):

        with self.assertRaises(ValueError):

            self.queue.drain(limit=0)

    def test_oversized_event(self):

        event = NetworkEvent.create(
            EventType.SYSTEM_ERROR,
            "test_monitor",
            payload={
                "message": "x" * MAX_EVENT_BYTES
            }
        )

        self.assertFalse(
            self.queue.publish(event)
        )

        self.assertEqual(
            self.queue.statistics()["oversized"],
            1
        )

    def test_concurrent_producers(self):

        queue = BoundedEventQueue(capacity=100)

        def producer(number):

            return queue.publish(
                self.create_event(number)
            )

        with ThreadPoolExecutor(
            max_workers=8
        ) as executor:

            results = list(
                executor.map(producer, range(500))
            )

        self.assertEqual(sum(results), 100)

        stats = queue.statistics()

        self.assertEqual(stats["pending"], 100)
        self.assertEqual(stats["published"], 100)
        self.assertEqual(stats["rejected"], 400)

    def test_concurrent_consumers(self):

        queue = BoundedEventQueue(capacity=100)

        for number in range(100):

            queue.publish(
                self.create_event(number)
            )

        def consumer(_):

            event = queue.consume()

            if event is None:
                return None

            return event.event_id

        with ThreadPoolExecutor(
            max_workers=8
        ) as executor:

            results = list(
                executor.map(consumer, range(150))
            )

        consumed = [
            value for value in results
            if value is not None
        ]

        self.assertEqual(len(consumed), 100)
        self.assertEqual(len(set(consumed)), 100)
        self.assertEqual(len(queue), 0)

    def test_statistics_consistency(self):

        for number in range(5):

            self.queue.publish(
                self.create_event(number)
            )

        self.queue.consume()

        stats = self.queue.statistics()

        self.assertEqual(
            stats["published"],
            stats["consumed"] + stats["pending"]
        )

        self.assertEqual(
            stats["published"] + stats["rejected"],
            5
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
