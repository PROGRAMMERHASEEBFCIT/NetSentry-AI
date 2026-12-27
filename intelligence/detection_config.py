"""Configurable thresholds for live security detection."""

import math

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DetectionConfig:

    high_packet_rate: float = 1000.0

    high_bandwidth_mbps: float = 50.0

    port_scan_threshold: int = 20

    high_icmp_rate: float = 100.0

    high_syn_rate: float = 100.0

    minimum_window_seconds: float = 1.0

    cooldown_seconds: float = 30.0

    def __post_init__(self):

        thresholds = (
            self.high_packet_rate,
            self.high_bandwidth_mbps,
            self.high_icmp_rate,
            self.high_syn_rate,
            self.minimum_window_seconds,
            self.cooldown_seconds
        )

        for value in thresholds:

            if (
                type(value) not in (int, float)
                or not math.isfinite(value)
                or value <= 0
            ):

                raise ValueError(
                    "Detection thresholds must be "
                    "positive and finite."
                )

        if (
            type(self.port_scan_threshold) is not int
            or not 2 <= self.port_scan_threshold <= 65536
        ):

            raise ValueError(
                "Invalid port scan threshold."
            )
