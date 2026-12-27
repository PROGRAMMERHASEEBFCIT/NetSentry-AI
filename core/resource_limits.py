"""Centralized resource limits for network analysis."""

import math

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ResourceLimits:

    analysis_timeout_seconds: float = 30.0

    max_output_bytes: int = 32 * 1024 * 1024

    max_line_bytes: int = 4096

    max_stderr_bytes: int = 8192

    max_packets: int = 250_000

    max_unique_sources: int = 50_000

    max_unique_destinations: int = 50_000

    max_syn_pairs: int = 25_000

    max_syn_port_entries: int = 100_000

    address_cache_capacity: int = 4096

    max_alerts_per_window: int = 100

    cleanup_timeout_seconds: float = 5.0

    def __post_init__(self):

        integer_fields = (
            "max_output_bytes",
            "max_line_bytes",
            "max_stderr_bytes",
            "max_packets",
            "max_unique_sources",
            "max_unique_destinations",
            "max_syn_pairs",
            "max_syn_port_entries",
            "address_cache_capacity",
            "max_alerts_per_window"
        )

        for name in integer_fields:

            value = getattr(self, name)

            if type(value) is not int or value < 1:

                raise ValueError(
                    f"{name} must be a positive integer."
                )

        timeout_fields = (
            "analysis_timeout_seconds",
            "cleanup_timeout_seconds"
        )

        for name in timeout_fields:

            value = getattr(self, name)

            if (
                type(value) not in (int, float)
                or not math.isfinite(value)
                or value <= 0
            ):

                raise ValueError(
                    f"{name} must be positive and finite."
                )

        if self.max_line_bytes > self.max_output_bytes:

            raise ValueError(
                "Line limit cannot exceed output limit."
            )

        if self.max_unique_sources > self.max_packets:

            raise ValueError(
                "Source limit cannot exceed packet limit."
            )

        if self.max_unique_destinations > self.max_packets:

            raise ValueError(
                "Destination limit cannot exceed packet limit."
            )

        if self.max_syn_pairs > self.max_syn_port_entries:

            raise ValueError(
                "SYN pair limit cannot exceed port entry limit."
            )


DEFAULT_RESOURCE_LIMITS = ResourceLimits()
