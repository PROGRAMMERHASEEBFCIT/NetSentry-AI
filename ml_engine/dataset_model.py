"""Structured machine learning dataset partitions."""

from dataclasses import dataclass

from ml_engine.feature_model import NetworkFeature


@dataclass(frozen=True, slots=True)
class DatasetPartition:

    training: tuple[NetworkFeature, ...]

    testing: tuple[NetworkFeature, ...]

    original_count: int

    excluded_training_rows: int

    random_seed: int

    @property
    def training_count(self):

        return len(self.training)

    @property
    def testing_count(self):

        return len(self.testing)

    @property
    def training_sessions(self):

        return tuple(sorted({
            feature.run_id
            for feature in self.training
        }))

    @property
    def testing_sessions(self):

        return tuple(sorted({
            feature.run_id
            for feature in self.testing
        }))

    @property
    def retained_count(self):

        return (
            self.training_count
            + self.testing_count
        )

    def statistics(self):

        return {
            "original_count": self.original_count,
            "training_count": self.training_count,
            "testing_count": self.testing_count,
            "training_sessions": self.training_sessions,
            "testing_sessions": self.testing_sessions,
            "excluded_training_rows":
                self.excluded_training_rows,
            "retained_count": self.retained_count,
            "random_seed": self.random_seed
        }
