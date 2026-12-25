"""Thread-safe bounded event queue for NetSentry AI."""

import json

from collections import deque
from threading import Lock

from core.events import NetworkEvent


DEFAULT_CAPACITY = 1000
MAX_EVENT_BYTES = 65536


class BoundedEventQueue:
    """Provide bounded, thread-safe event buffering."""

    def __init__(self, capacity=DEFAULT_CAPACITY):

        if type(capacity) is not int or capacity <= 0:
            raise ValueError(
                "Queue capacity must be a positive integer."
            )

        self._capacity = capacity
        self._queue = deque()
        self._lock = Lock()

        self._published = 0
        self._consumed = 0
        self._rejected = 0
        self._oversized = 0
        self._high_watermark = 0

    def publish(self, event):
        """Publish an event without waiting for queue space."""

        if not isinstance(event, NetworkEvent):
            raise TypeError(
                "Expected a NetworkEvent instance."
            )

        event_size = len(
            json.dumps(
                event.to_dict(),
                allow_nan=False
            ).encode("utf-8")
        )

        with self._lock:

            if event_size > MAX_EVENT_BYTES:

                self._rejected += 1
                self._oversized += 1

                return False

            if len(self._queue) >= self._capacity:

                self._rejected += 1

                return False

            self._queue.append(event)

            self._published += 1

            self._high_watermark = max(
                self._high_watermark,
                len(self._queue)
            )

            return True

    def consume(self):
        """Retrieve the oldest event, or None if empty."""

        with self._lock:

            if not self._queue:
                return None

            event = self._queue.popleft()

            self._consumed += 1

            return event

    def drain(self, limit=100):
        """Retrieve a bounded batch of pending events."""

        if type(limit) is not int or limit <= 0:
            raise ValueError(
                "Drain limit must be a positive integer."
            )

        with self._lock:

            count = min(
                limit,
                len(self._queue)
            )

            events = [
                self._queue.popleft()
                for _ in range(count)
            ]

            self._consumed += count

            return events

    def statistics(self):
        """Return a consistent snapshot of queue statistics."""

        with self._lock:

            return {
                "capacity": self._capacity,
                "pending": len(self._queue),
                "published": self._published,
                "consumed": self._consumed,
                "rejected": self._rejected,
                "oversized": self._oversized,
                "high_watermark": self._high_watermark,
                "utilization_percent": round(
                    len(self._queue)
                    / self._capacity * 100,
                    2
                )
            }

    def __len__(self):

        with self._lock:

            return len(self._queue)
