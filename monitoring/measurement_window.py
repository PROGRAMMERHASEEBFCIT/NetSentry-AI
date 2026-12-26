"""Construct consecutive notification-observed measurement windows."""

import math

from dataclasses import dataclass
from datetime import datetime, timedelta
from threading import Lock

from core.time_utils import (
    normalize_timestamp,
    format_timestamp
)


@dataclass(frozen=True, slots=True)
class MeasurementWindow:

    start: datetime

    end: datetime

    def __post_init__(self):

        for timestamp in (self.start, self.end):

            if not isinstance(timestamp, datetime):

                raise TypeError(
                    "Window timestamps must be datetime objects."
                )

            if timestamp.utcoffset() is None:

                raise ValueError(
                    "Window timestamps must be timezone-aware."
                )

        start = normalize_timestamp(
            self.start.isoformat()
        )

        end = normalize_timestamp(
            self.end.isoformat()
        )

        if end <= start:

            raise ValueError(
                "Window end must be after window start."
            )

        object.__setattr__(self, "start", start)
        object.__setattr__(self, "end", end)

    @property
    def duration_seconds(self):

        return (
            self.end - self.start
        ).total_seconds()

    def to_dict(self):

        return {
            "window_start": format_timestamp(self.start),
            "window_end": format_timestamp(self.end),
            "duration_seconds": self.duration_seconds,
            "timing_basis": "notification_observed"
        }


class MeasurementWindowClock:

    def __init__(self, started_at, monotonic_start):

        self._started_at = normalize_timestamp(
            started_at
        )

        self._validate_monotonic(monotonic_start)

        self._monotonic_start = monotonic_start

        self._last_monotonic = monotonic_start

        self._last_boundary = self._started_at

        self._window_count = 0

        self._lock = Lock()

    @staticmethod
    def _validate_monotonic(value):

        if (
            type(value) not in (int, float)
            or not math.isfinite(value)
        ):

            raise ValueError(
                "Monotonic timestamp must be finite."
            )

    def advance(self, monotonic_end):

        self._validate_monotonic(monotonic_end)

        with self._lock:

            if monotonic_end <= self._last_monotonic:

                raise ValueError(
                    "Measurement boundaries must advance."
                )

            elapsed = (
                monotonic_end - self._monotonic_start
            )

            boundary = (
                self._started_at
                + timedelta(seconds=elapsed)
            )

            window = MeasurementWindow(
                start=self._last_boundary,
                end=boundary
            )

            self._last_monotonic = monotonic_end

            self._last_boundary = boundary

            self._window_count += 1

            return window

    def statistics(self):

        with self._lock:

            return {
                "window_count": self._window_count,

                "started_at":
                    format_timestamp(self._started_at),

                "last_boundary":
                    format_timestamp(self._last_boundary),

                "elapsed_seconds": (
                    self._last_boundary - self._started_at
                ).total_seconds()
            }
