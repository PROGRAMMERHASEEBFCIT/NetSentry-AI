"""Structured and immutable anomaly detection results."""

from dataclasses import dataclass, asdict
from enum import StrEnum


class AnomalyClassification(StrEnum):

    NORMAL = "normal"

    ANOMALOUS = "anomalous"


@dataclass(frozen=True, slots=True)
class AnomalyResult:
    """Traceable statistical classification of one observation."""

    metric_id: int

    run_id: int

    model_id: str

    training_source: str

    observation_source: str

    feature_names: tuple[str, ...]

    feature_values: tuple[float, ...]

    raw_score: float

    decision_score: float

    anomaly_margin: float

    classification: AnomalyClassification

    @property
    def is_anomalous(self):

        return (
            self.classification
            == AnomalyClassification.ANOMALOUS
        )

    def to_dict(self):

        result = asdict(self)

        result["classification"] = (
            self.classification.value
        )

        result["feature_names"] = list(
            self.feature_names
        )

        result["feature_values"] = list(
            self.feature_values
        )

        result["is_anomalous"] = (
            self.is_anomalous
        )

        return result


@dataclass(frozen=True, slots=True)
class AnomalyBatchResult:
    """Structured results from a complete scoring operation."""

    model_id: str

    results: tuple[AnomalyResult, ...]

    scoring_duration_seconds: float

    @property
    def total_count(self):

        return len(self.results)

    @property
    def anomalous_count(self):

        return sum(
            result.is_anomalous
            for result in self.results
        )

    @property
    def normal_count(self):

        return (
            self.total_count
            - self.anomalous_count
        )

    @property
    def anomaly_rate(self):

        if not self.total_count:

            return 0.0

        return (
            self.anomalous_count
            / self.total_count
            * 100
        )

    @property
    def anomalies(self):

        return tuple(
            sorted(
                (
                    result
                    for result in self.results
                    if result.is_anomalous
                ),
                key=lambda result: (
                    result.decision_score,
                    result.metric_id
                )
            )
        )

    def statistics(self):

        return {
            "model_id": self.model_id,
            "total_count": self.total_count,
            "normal_count": self.normal_count,
            "anomalous_count": self.anomalous_count,
            "anomaly_rate": self.anomaly_rate,
            "scoring_duration_seconds": (
                self.scoring_duration_seconds
            )
        }
