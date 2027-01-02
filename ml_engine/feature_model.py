"""Immutable network feature records."""

from dataclasses import dataclass

from ml_engine.feature_config import (
    FeatureProfile,
    FEATURE_SCHEMA_VERSION
)


@dataclass(frozen=True, slots=True)
class NetworkFeature:

    metric_id: int

    run_id: int

    window_start: str

    window_end: str

    duration_seconds: float

    packet_count: int

    byte_count: int

    profile: FeatureProfile

    values: tuple[float, ...]

    schema_version: int = FEATURE_SCHEMA_VERSION

    def to_dict(self):

        return {
            "metric_id": self.metric_id,
            "run_id": self.run_id,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "duration_seconds": self.duration_seconds,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "profile": self.profile.value,
            "values": list(self.values),
            "schema_version": self.schema_version
        }
