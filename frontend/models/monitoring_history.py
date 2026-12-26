"""Bounded time-series history for live monitoring charts."""

import math

from collections import deque
from dataclasses import dataclass

from core.events import NetworkEvent, EventType
from core.time_utils import normalize_timestamp


@dataclass(frozen=True, slots=True)
class MonitoringPoint:

    elapsed_seconds: float
    packets_per_second: float
    bandwidth_mbps: float
    packet_count: int
    byte_count: int


class MonitoringHistory:

    def __init__(self, capacity=120):

        if type(capacity) is not int or capacity < 1:
            raise ValueError("Capacity must be positive.")

        self._capacity = capacity
        self._points = deque(maxlen=capacity)

        self._started_at = None
        self._last_end = None
        self._run_id = None

        self._total_packets = 0
        self._total_bytes = 0
        self._measurement_count = 0

    @staticmethod
    def _validate_rate(value):

        if (
            type(value) not in (int, float)
            or not math.isfinite(value)
            or value < 0
        ):
            raise ValueError("Invalid traffic rate.")

        return float(value)

    @staticmethod
    def _validate_count(value):

        if type(value) is not int or value < 0:
            raise ValueError("Invalid traffic count.")

        return value

    def append_event(self, event):

        if not isinstance(event, NetworkEvent):
            raise TypeError("Invalid network event.")

        if event.event_type != EventType.TRAFFIC_METRIC:
            return False

        if event.run_id is None:
            raise ValueError("Missing monitoring run ID.")

        if (
            self._run_id is not None
            and event.run_id != self._run_id
        ):
            raise ValueError("Event belongs to another run.")

        payload = event.payload

        start = normalize_timestamp(
            payload["window_start"]
        )

        end = normalize_timestamp(
            payload["window_end"]
        )

        if end <= start:
            raise ValueError("Invalid measurement window.")

        if (
            self._last_end is not None
            and start < self._last_end
        ):
            raise ValueError(
                "Duplicate or overlapping measurement."
            )

        packet_count = self._validate_count(
            payload["packet_count"]
        )

        byte_count = self._validate_count(
            payload["byte_count"]
        )

        packet_rate = self._validate_rate(
            payload["packets_per_second"]
        )

        bit_rate = self._validate_rate(
            payload["bits_per_second"]
        )

        origin = (
            self._started_at
            if self._started_at is not None
            else start
        )

        elapsed = (end - origin).total_seconds()

        point = MonitoringPoint(
            elapsed_seconds=elapsed,
            packets_per_second=packet_rate,
            bandwidth_mbps=bit_rate / 1000000,
            packet_count=packet_count,
            byte_count=byte_count
        )

        self._points.append(point)

        self._started_at = origin
        self._last_end = end
        self._run_id = event.run_id

        self._total_packets += packet_count
        self._total_bytes += byte_count
        self._measurement_count += 1

        return True

    def packet_series(self):

        return (
            [point.elapsed_seconds for point in self._points],
            [point.packets_per_second for point in self._points]
        )

    def bandwidth_series(self):

        return (
            [point.elapsed_seconds for point in self._points],
            [point.bandwidth_mbps for point in self._points]
        )

    def latest(self):

        if not self._points:
            return None

        return self._points[-1]

    def statistics(self):

        return {
            "run_id": self._run_id,
            "capacity": self._capacity,
            "stored_points": len(self._points),
            "measurement_count": self._measurement_count,
            "total_packets": self._total_packets,
            "total_bytes": self._total_bytes
        }

    def clear(self):

        self._points.clear()

        self._started_at = None
        self._last_end = None
        self._run_id = None

        self._total_packets = 0
        self._total_bytes = 0
        self._measurement_count = 0
