"""Validated historical network feature loading."""

from dataclasses import dataclass

from database.ml_feature_repository import (
    get_historical_measurements
)

from ml_engine.feature_config import (
    FeatureConfig,
    FeatureProfile
)

from ml_engine.feature_model import NetworkFeature

from ml_engine.feature_extractor import FeatureExtractor

from ml_engine.feature_validator import FeatureValidationError


@dataclass(frozen=True, slots=True)
class RejectedMeasurement:

    metric_id: int

    reason: str


@dataclass(frozen=True, slots=True)
class HistoricalFeatureResult:

    features: tuple[NetworkFeature, ...]

    total_measurements: int

    rejected_count: int

    rejection_samples: tuple[RejectedMeasurement, ...]

    @property
    def accepted_count(self):

        return len(self.features)

    @property
    def session_count(self):

        return len({
            feature.run_id
            for feature in self.features
        })

    @property
    def acceptance_rate(self):

        if self.total_measurements == 0:

            return 0.0

        return (
            self.accepted_count
            / self.total_measurements
            * 100
        )


class HistoricalFeatureLoader:

    MAX_REJECTION_SAMPLES = 100

    def __init__(self, config=None):

        self.config = (
            FeatureConfig()
            if config is None
            else config
        )

        self.extractor = FeatureExtractor(self.config)

    def load(self):

        measurements = get_historical_measurements(
            self.config
        )

        features = []

        rejection_samples = []

        rejected_count = 0

        seen_ids = set()

        for measurement in measurements:

            metric_id = measurement["metric_id"]

            try:

                if metric_id in seen_ids:

                    raise FeatureValidationError(
                        "Duplicate metric identifier."
                    )

                seen_ids.add(metric_id)

                topology = None

                if self.config.profile == FeatureProfile.EXTENDED:

                    topology = {
                        name: measurement[name]
                        for name in (
                            "endpoint_count",
                            "connection_count",
                            "mapped_packets",
                            "mapped_bytes"
                        )
                    }

                feature = self.extractor.extract(
                    metric_id=metric_id,
                    run_id=measurement["run_id"],
                    window_start=measurement["window_start"],
                    window_end=measurement["window_end"],
                    duration_seconds=measurement["duration_seconds"],
                    packet_count=measurement["packet_count"],
                    byte_count=measurement["byte_count"],
                    topology=topology
                )

                features.append(feature)

            except FeatureValidationError as error:

                rejected_count += 1

                if len(rejection_samples) < self.MAX_REJECTION_SAMPLES:

                    rejection_samples.append(
                        RejectedMeasurement(
                            metric_id=metric_id,
                            reason=str(error)
                        )
                    )

        if len(features) + rejected_count != len(measurements):

            raise RuntimeError(
                "Historical feature accounting mismatch."
            )

        return HistoricalFeatureResult(
            features=tuple(features),
            total_measurements=len(measurements),
            rejected_count=rejected_count,
            rejection_samples=tuple(rejection_samples)
        )
