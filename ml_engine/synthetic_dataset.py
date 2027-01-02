"""Reproducible synthetic network behavior for ML evaluation."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from types import MappingProxyType

import numpy as np

from ml_engine.feature_extractor import FeatureExtractor
from ml_engine.feature_model import NetworkFeature


SYNTHETIC_PROFILES = MappingProxyType({
    "idle": (0, 3, 60, 150, 0),
    "web_browsing": (5, 80, 100, 900, 0),
    "video_streaming": (80, 350, 900, 1400, 0),
    "file_transfer": (150, 600, 1000, 1500, 0),
    "high_packet_rate": (1500, 3500, 300, 900, 1),
    "high_bandwidth": (1800, 4000, 1200, 1500, 1),
    "small_packet_anomaly": (700, 1500, 40, 70, 1),
    "large_packet_anomaly": (50, 150, 3000, 8000, 1)
})


@dataclass(frozen=True, slots=True)
class SyntheticObservation:

    feature: NetworkFeature

    category: str

    label: int

    source: str = "synthetic"


class SyntheticDatasetGenerator:

    MAX_ROWS = 100000

    def __init__(self, random_seed=42):

        if (
            type(random_seed) is not int
            or not 0 <= random_seed <= 2**32 - 1
        ):

            raise ValueError("Invalid random seed.")

        self.random_seed = random_seed

        self.extractor = FeatureExtractor()

    def generate(self, rows_per_category=100):

        if (
            type(rows_per_category) is not int
            or rows_per_category < 1
            or rows_per_category * len(SYNTHETIC_PROFILES)
                > self.MAX_ROWS
        ):

            raise ValueError("Invalid synthetic dataset size.")

        rng = np.random.default_rng(self.random_seed)

        observations = []

        metric_id = 1

        origin = datetime(
            2027, 1, 1,
            tzinfo=timezone.utc
        )

        duration = 3.0

        for run_id, (category, parameters) in enumerate(
            SYNTHETIC_PROFILES.items(),
            start=1
        ):

            rate_min, rate_max, size_min, size_max, label = (
                parameters
            )

            for _ in range(rows_per_category):

                packet_rate = rng.uniform(
                    rate_min,
                    rate_max
                )

                packet_size = rng.uniform(
                    size_min,
                    size_max
                )

                packet_count = int(
                    round(packet_rate * duration)
                )

                byte_count = int(
                    round(packet_count * packet_size)
                )

                start = origin + timedelta(
                    seconds=(metric_id - 1) * duration
                )

                end = start + timedelta(
                    seconds=duration
                )

                feature = self.extractor.extract(
                    metric_id=metric_id,
                    run_id=run_id,
                    window_start=start.isoformat(),
                    window_end=end.isoformat(),
                    duration_seconds=duration,
                    packet_count=packet_count,
                    byte_count=byte_count
                )

                observations.append(
                    SyntheticObservation(
                        feature=feature,
                        category=category,
                        label=label
                    )
                )

                metric_id += 1

        return tuple(observations)
