"""Configuration for reproducible ML dataset construction."""

import math

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DatasetConfig:

    test_fraction: float = 0.25

    random_seed: int = 42

    maximum_training_rows_per_session: int = 100

    minimum_training_rows: int = 100

    minimum_test_rows: int = 20

    minimum_sessions: int = 4

    def __post_init__(self):

        if (
            type(self.test_fraction) not in (int, float)
            or not 0.1 <= self.test_fraction <= 0.5
            or not math.isfinite(self.test_fraction)
        ):

            raise ValueError("Invalid test fraction.")

        if (
            type(self.random_seed) is not int
            or not 0 <= self.random_seed <= 2**32 - 1
        ):

            raise ValueError("Invalid random seed.")

        for name in (
            "maximum_training_rows_per_session",
            "minimum_training_rows",
            "minimum_test_rows",
            "minimum_sessions"
        ):

            value = getattr(self, name)

            if (
                type(value) is not int
                or not 1 <= value <= 1000000
            ):

                raise ValueError(
                    f"Invalid dataset configuration: {name}"
                )

        if self.minimum_sessions < 2:

            raise ValueError(
                "At least two sessions are required."
            )
