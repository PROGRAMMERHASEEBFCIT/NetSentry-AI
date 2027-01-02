"""Validated numerical preprocessing for network ML."""

from dataclasses import dataclass

import numpy as np

from ml_engine.feature_config import FeatureConfig

from ml_engine.feature_validator import validate_feature

from ml_engine.dataset_model import DatasetPartition


class PreprocessingError(ValueError):
    """Raised when numerical preprocessing fails."""


@dataclass(frozen=True, slots=True, eq=False)
class FeatureMatrix:

    values: np.ndarray

    feature_names: tuple[str, ...]

    metric_ids: tuple[int, ...]

    run_ids: tuple[int, ...]

    @property
    def row_count(self):

        return self.values.shape[0]

    @property
    def feature_count(self):

        return self.values.shape[1]


@dataclass(frozen=True, slots=True, eq=False)
class PreparedDataset:

    training: FeatureMatrix

    testing: FeatureMatrix


class FeaturePreprocessor:

    def __init__(self, config=None):

        self.config = (
            FeatureConfig()
            if config is None
            else config
        )

        if not isinstance(self.config, FeatureConfig):

            raise PreprocessingError(
                "Invalid feature configuration."
            )

    def transform(self, features):

        if not isinstance(features, (tuple, list)):

            raise PreprocessingError(
                "Features must be a bounded sequence."
            )

        if not features:

            raise PreprocessingError(
                "Cannot transform an empty dataset."
            )

        if len(features) > self.config.maximum_dataset_rows:

            raise PreprocessingError(
                "Dataset exceeds configured row limit."
            )

        metric_ids = []

        run_ids = []

        rows = []

        seen_ids = set()

        for feature in features:

            validate_feature(
                feature,
                self.config
            )

            if feature.metric_id in seen_ids:

                raise PreprocessingError(
                    "Duplicate metric identifier."
                )

            seen_ids.add(feature.metric_id)

            metric_ids.append(feature.metric_id)

            run_ids.append(feature.run_id)

            rows.append(feature.values)

        matrix = np.asarray(
            rows,
            dtype=np.float64
        )

        expected_shape = (
            len(features),
            self.config.feature_count
        )

        if matrix.shape != expected_shape:

            raise PreprocessingError(
                "Invalid numerical matrix dimensions."
            )

        if not np.isfinite(matrix).all():

            raise PreprocessingError(
                "Non-finite numerical values detected."
            )

        if np.any(matrix < 0):

            raise PreprocessingError(
                "Negative feature values detected."
            )

        matrix = np.frombuffer(
            matrix.tobytes(),
            dtype=np.float64
        ).reshape(expected_shape)

        return FeatureMatrix(
            values=matrix,
            feature_names=self.config.feature_names,
            metric_ids=tuple(metric_ids),
            run_ids=tuple(run_ids)
        )

    def prepare(self, partition):

        if not isinstance(partition, DatasetPartition):

            raise PreprocessingError(
                "Invalid dataset partition."
            )

        for name in (
            "original_count",
            "excluded_training_rows"
        ):

            value = getattr(partition, name)

            if (
                type(value) is not int
                or not 0 <= value <= self.config.maximum_dataset_rows
            ):

                raise PreprocessingError(
                    f"Invalid partition counter: {name}"
                )

        training = self.transform(
            partition.training
        )

        testing = self.transform(
            partition.testing
        )

        if set(training.run_ids) & set(testing.run_ids):

            raise PreprocessingError(
                "Session leakage detected."
            )

        if set(training.metric_ids) & set(testing.metric_ids):

            raise PreprocessingError(
                "Observation leakage detected."
            )

        if (
            training.row_count
            + testing.row_count
            + partition.excluded_training_rows
            != partition.original_count
        ):

            raise PreprocessingError(
                "Dataset accounting mismatch."
            )

        return PreparedDataset(
            training=training,
            testing=testing
        )
