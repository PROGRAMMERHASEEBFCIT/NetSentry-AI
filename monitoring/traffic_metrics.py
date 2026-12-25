"""Validated traffic measurement models."""

import math

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TrafficMetrics:

    packet_count: int

    byte_count: int

    duration_seconds: float

    def __post_init__(self):

        for name, value in (
            ("packet_count", self.packet_count),
            ("byte_count", self.byte_count)
        ):

            if type(value) is not int or value < 0:

                raise ValueError(
                    f"{name} must be a non-negative integer."
                )

        if (
            type(self.duration_seconds) not in (int, float)
            or not math.isfinite(self.duration_seconds)
            or self.duration_seconds <= 0
        ):

            raise ValueError(
                "Duration must be positive and finite."
            )

        if self.packet_count == 0 and self.byte_count != 0:

            raise ValueError(
                "Empty traffic cannot contain bytes."
            )

    @property
    def packets_per_second(self):

        return (
            self.packet_count / self.duration_seconds
        )

    @property
    def bits_per_second(self):

        return (
            self.byte_count * 8 / self.duration_seconds
        )

    @property
    def average_packet_size(self):

        if self.packet_count == 0:
            return 0.0

        return self.byte_count / self.packet_count

    def to_dict(self):

        return {
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "duration_seconds": self.duration_seconds,
            "packets_per_second": self.packets_per_second,
            "bits_per_second": self.bits_per_second,
            "average_packet_size": self.average_packet_size
        }
