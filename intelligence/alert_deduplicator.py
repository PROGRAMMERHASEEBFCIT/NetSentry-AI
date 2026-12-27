"""Bounded cooldown tracking for live security alerts."""

import math

from collections import OrderedDict
from threading import Lock

from intelligence.security_alert import SecurityAlert


class AlertDeduplicator:

    def __init__(
        self,
        cooldown_seconds=30.0,
        capacity=10000
    ):

        if (
            type(cooldown_seconds) not in (int, float)
            or not math.isfinite(cooldown_seconds)
            or cooldown_seconds <= 0
        ):
            raise ValueError("Invalid alert cooldown.")

        if type(capacity) is not int or capacity < 1:
            raise ValueError("Invalid deduplication capacity.")

        self._cooldown = cooldown_seconds
        self._capacity = capacity

        self._entries = OrderedDict()

        self._lock = Lock()

        self._accepted = 0
        self._suppressed = 0
        self._evicted = 0

        self._last_observed = None

    def allow(self, alert, observed_at):

        if not isinstance(alert, SecurityAlert):
            raise TypeError("Invalid security alert.")

        if (
            type(observed_at) not in (int, float)
            or not math.isfinite(observed_at)
            or observed_at < 0
        ):
            raise ValueError("Invalid observation time.")

        fingerprint = alert.fingerprint

        with self._lock:

            if (
                self._last_observed is not None
                and observed_at < self._last_observed
            ):
                raise ValueError(
                    "Observation time moved backwards."
                )

            self._last_observed = observed_at

            # Remove entries whose cooldown has expired.

            while self._entries:

                oldest_key = next(iter(self._entries))

                oldest_time = self._entries[oldest_key]

                if (
                    observed_at - oldest_time
                    < self._cooldown
                ):
                    break

                self._entries.popitem(last=False)

            previous = self._entries.get(fingerprint)

            if previous is not None:

                self._suppressed += 1

                return False

            if len(self._entries) >= self._capacity:

                self._entries.popitem(last=False)

                self._evicted += 1

            self._entries[fingerprint] = observed_at

            self._accepted += 1

            return True

    def statistics(self):

        with self._lock:

            return {
                "cooldown_seconds": self._cooldown,
                "capacity": self._capacity,
                "tracked_fingerprints": len(self._entries),
                "accepted": self._accepted,
                "suppressed": self._suppressed,
                "evicted": self._evicted
            }

    def clear(self):

        with self._lock:

            self._entries.clear()

            self._accepted = 0
            self._suppressed = 0
            self._evicted = 0

            self._last_observed = None
