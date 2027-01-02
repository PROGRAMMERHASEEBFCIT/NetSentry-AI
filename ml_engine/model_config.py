"""Configuration for local Isolation Forest anomaly detection."""

import math

from dataclasses import dataclass


MODEL_SCHEMA_VERSION = 1

MODEL_ALGORITHM = "isolation_forest"


@dataclass(frozen=True, slots=True)
class ModelConfig:
    """Validated and immutable anomaly model configuration."""

    n_estimators: int = 100

    contamination: float = 0.05

    random_seed: int = 42

    max_samples: int = 256

    minimum_training_rows: int = 100

    maximum_training_rows: int = 100_000

    n_jobs: int = 1

    def __post_init__(self):

        self._validate_integer(
            self.n_estimators,
            "n_estimators",
            10,
            500
        )

        if (
            type(self.contamination) not in (int, float)
            or not 0.001 <= self.contamination <= 0.5
            or not math.isfinite(self.contamination)
        ):

            raise ValueError(
                "contamination must be between 0.001 and 0.5"
            )

        self._validate_integer(
            self.random_seed,
            "random_seed",
            0,
            2**32 - 1
        )

        self._validate_integer(
            self.max_samples,
            "max_samples",
            16,
            4096
        )

        self._validate_integer(
            self.minimum_training_rows,
            "minimum_training_rows",
            16,
            100_000
        )

        self._validate_integer(
            self.maximum_training_rows,
            "maximum_training_rows",
            self.minimum_training_rows,
            1_000_000
        )

        self._validate_integer(
            self.n_jobs,
            "n_jobs",
            1,
            4
        )

    @staticmethod
    def _validate_integer(value, name, minimum, maximum):

        if (
            type(value) is not int
            or not minimum <= value <= maximum
        ):

            raise ValueError(
                f"{name} must be an integer between "
                f"{minimum} and {maximum}"
            )

    def estimator_parameters(self, training_rows):

        self._validate_integer(
            training_rows,
            "training_rows",
            self.minimum_training_rows,
            self.maximum_training_rows
        )

        return {
            "n_estimators": self.n_estimators,
            "contamination": self.contamination,
            "random_state": self.random_seed,
            "max_samples": min(
                self.max_samples,
                training_rows
            ),
            "max_features": 1.0,
            "n_jobs": self.n_jobs,
            "bootstrap": False,
            "warm_start": False
        }
