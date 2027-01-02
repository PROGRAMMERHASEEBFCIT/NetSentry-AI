"""Local Isolation Forest model training engine."""

import math
import time
import uuid

from dataclasses import dataclass
from datetime import datetime, timezone

import numpy as np
import sklearn

from sklearn.ensemble import IsolationForest

from ml_engine.feature_config import (
    FeatureConfig,
    FEATURE_SCHEMA_VERSION
)

from ml_engine.model_config import (
    ModelConfig,
    MODEL_ALGORITHM,
    MODEL_SCHEMA_VERSION
)

from ml_engine.model_metadata import ModelMetadata

from ml_engine.model_input_validator import (
    validate_model_input
)


class ModelTrainingError(RuntimeError):
    """Raised when anomaly model training fails."""


@dataclass(frozen=True, slots=True, eq=False)
class TrainedAnomalyModel:
    """A fitted estimator and its associated metadata."""

    estimator: IsolationForest

    metadata: ModelMetadata

    feature_config: FeatureConfig


class AnomalyModelTrainer:
    """Train reproducible local anomaly detection models."""

    ALLOWED_SOURCES = frozenset({
        "historical",
        "synthetic"
    })

    def __init__(
        self,
        feature_config=None,
        model_config=None
    ):

        self.feature_config = (
            FeatureConfig()
            if feature_config is None
            else feature_config
        )

        self.model_config = (
            ModelConfig()
            if model_config is None
            else model_config
        )

        if not isinstance(
            self.feature_config,
            FeatureConfig
        ):

            raise ValueError(
                "Invalid feature configuration"
            )

        if not isinstance(
            self.model_config,
            ModelConfig
        ):

            raise ValueError(
                "Invalid model configuration"
            )

    def train(
        self,
        matrix,
        training_source
    ):

        if (
            type(training_source) is not str
            or training_source not in self.ALLOWED_SOURCES
        ):

            raise ValueError(
                "Unsupported training source"
            )

        validate_model_input(
            matrix,
            self.feature_config,
            minimum_rows=(
                self.model_config.minimum_training_rows
            ),
            maximum_rows=(
                self.model_config.maximum_training_rows
            )
        )

        values = np.array(
            matrix.values,
            dtype=np.float64,
            copy=True,
            order="C"
        )

        if not np.any(
            np.max(values, axis=0)
            != np.min(values, axis=0)
        ):

            raise ModelTrainingError(
                "Training data has no feature variation"
            )

        parameters = (
            self.model_config.estimator_parameters(
                matrix.row_count
            )
        )

        estimator = IsolationForest(**parameters)

        started = time.perf_counter()

        try:

            estimator.fit(values)

        except (ValueError, RuntimeError) as error:

            raise ModelTrainingError(
                "Isolation Forest training failed"
            ) from error

        duration = time.perf_counter() - started

        offset = float(estimator.offset_)

        if not math.isfinite(offset):

            raise ModelTrainingError(
                "Model produced an invalid decision offset"
            )

        if len(estimator.estimators_) != (
            self.model_config.n_estimators
        ):

            raise ModelTrainingError(
                "Unexpected number of trained estimators"
            )

        if estimator.n_features_in_ != (
            self.feature_config.feature_count
        ):

            raise ModelTrainingError(
                "Trained model feature count mismatch"
            )

        metadata = ModelMetadata(
            model_id=uuid.uuid4().hex,
            algorithm=MODEL_ALGORITHM,
            model_schema_version=MODEL_SCHEMA_VERSION,
            feature_schema_version=FEATURE_SCHEMA_VERSION,
            feature_profile=self.feature_config.profile.value,
            feature_names=matrix.feature_names,
            training_source=training_source,
            trained_at=datetime.now(
                timezone.utc
            ).isoformat(),
            training_rows=matrix.row_count,
            training_sessions=len(set(matrix.run_ids)),
            estimator_count=len(estimator.estimators_),
            samples_per_tree=int(estimator.max_samples_),
            decision_offset=offset,
            training_duration_seconds=duration,
            sklearn_version=sklearn.__version__,
            numpy_version=np.__version__,
            configuration=self.model_config
        )

        return TrainedAnomalyModel(
            estimator=estimator,
            metadata=metadata,
            feature_config=self.feature_config
        )
