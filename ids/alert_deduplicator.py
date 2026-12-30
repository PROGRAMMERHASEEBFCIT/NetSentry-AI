"""Bounded duplicate detection for normalized IDS evidence."""

import hashlib
import json

from ids.alert_model import IDSAlert


class AlertDeduplicationLimitExceeded(RuntimeError):
    """Raised when duplicate tracking capacity is exhausted."""


class AlertDeduplicator:
    """Track repeated evidence without merging distinct packets."""

    def __init__(self, max_entries=100_000):

        if type(max_entries) is not int:

            raise TypeError(
                "Deduplication capacity must be an integer"
            )

        if not 1 <= max_entries <= 1_000_000:

            raise ValueError(
                "Invalid deduplication capacity"
            )

        self.max_entries = max_entries

        self._seen = set()

    @staticmethod
    def fingerprint(alert):

        if not isinstance(alert, IDSAlert):

            raise TypeError(
                "Expected IDSAlert"
            )

        data = alert.to_dict()

        if alert.packet_number is not None:

            data.pop("line_number")

        encoded = json.dumps(
            data,
            sort_keys=True,
            ensure_ascii=True,
            separators=(",", ":")
        ).encode("utf-8")

        return hashlib.sha256(
            encoded
        ).digest()

    def is_duplicate(self, alert):

        fingerprint = self.fingerprint(alert)

        if fingerprint in self._seen:

            return True

        if len(self._seen) >= self.max_entries:

            raise AlertDeduplicationLimitExceeded(
                "Alert deduplication capacity exceeded"
            )

        self._seen.add(fingerprint)

        return False

    @property
    def tracked_count(self):

        return len(self._seen)

    def clear(self):

        self._seen.clear()
