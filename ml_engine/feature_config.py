"""Configuration for versioned network feature extraction."""

import math

from dataclasses import dataclass
from enum import StrEnum


FEATURE_SCHEMA_VERSION = 1


class FeatureProfile(StrEnum):

    CORE = "core"

    EXTENDED = "extended"


CORE_FEATURES = (
    "packets_per_second",
    "bytes_per_second",
    "average_packet_size"
)


EXTENDED_FEATURES = CORE_FEATURES + (
    "endpoint_count",
    "connection_count",
    "endpoints_per_second",
    "connections_per_second",
    "mapped_packet_ratio",
    "mapped_byte_ratio"
)


@dataclass(frozen=True, slots=True)
class FeatureConfig:

    profile: FeatureProfile = FeatureProfile.CORE

    minimum_window_seconds: float = 1.0

    maximum_dataset_rows: int = 100000

    def __post_init__(self):

        if not isinstance(self.profile, FeatureProfile):

            raise ValueError(
                "Invalid feature profile."
            )

        duration = self.minimum_window_seconds

        if (
            type(duration) not in (int, float)
            or not 0.001 <= duration <= 3600
            or not math.isfinite(duration)
        ):

            raise ValueError(
                "Invalid minimum window duration."
            )

        if (
            type(self.maximum_dataset_rows) is not int
            or not 1 <= self.maximum_dataset_rows <= 1000000
        ):

            raise ValueError(
                "Invalid dataset row limit."
            )

    @property
    def feature_names(self):

        if self.profile == FeatureProfile.EXTENDED:

            return EXTENDED_FEATURES

        return CORE_FEATURES

    @property
    def feature_count(self):

        return len(self.feature_names)
