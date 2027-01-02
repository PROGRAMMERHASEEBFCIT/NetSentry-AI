"""Validated local anomaly scoring and evidence generation."""

import math
import time

import numpy as np

from sklearn.ensemble import IsolationForest
from sklearn.utils.validation import check_is_fitted
from sklearn.exceptions import NotFittedError

from ml_engine.feature_config import (
    FEATURE_SCHEMA_VERSION
)

from ml_engine.model_config import (
    MODEL_SCHEMA_VERSION,
    MODEL_ALGORITHM
)

from ml_engine.model_trainer import (
    TrainedAnomalyModel
)

from ml_engine.model_input_validator import (
    validate_model_input
)

from ml_engine.anomaly_result import (
    AnomalyClassification,
    AnomalyResult,
    AnomalyBatchResult
)


class AnomalyScoringError(RuntimeError):
    """Raised when anomaly scoring cannot complete safely."""


class AnomalyScorer:
    """Generate traceable classifications from a fitted model."""

    ALLOWED_SOURCES = frozenset({
        "historical",
        "synthetic",
        "live"
    })

    def __init__(
        self,
        trained_model,
        maximum_scoring_rows=100_000
    ):

        if not isinstance(
            trained_model,
            TrainedAnomalyModel
        ):

            raise ValueError(
                "Expected a trained anomaly model"
            )

        if (
            type(maximum_scoring_rows) is not int
            or not 1 <= maximum_scoring_rows <= 1_000_000
        ):

            raise ValueError(
                "Invalid scoring row limit"
            )

        self.trained_model = trained_model

        self.maximum_scoring_rows = (
            maximum_scoring_rows
        )

        self._validate_model()

    def _validate_model(self):

        model = self.trained_model

        metadata = model.metadata

        estimator = model.estimator

        config = model.feature_config

        if not isinstance(estimator, IsolationForest):

            raise AnomalyScoringError(
                "Unsupported model estimator"
            )

        if metadata.algorithm != MODEL_ALGORITHM:

            raise AnomalyScoringError(
                "Unsupported model algorithm"
            )

        if metadata.model_schema_version != MODEL_SCHEMA_VERSION:

            raise AnomalyScoringError(
                "Model schema version mismatch"
            )

        if metadata.feature_schema_version != FEATURE_SCHEMA_VERSION:

            raise AnomalyScoringError(
                "Feature schema version mismatch"
            )

        if metadata.feature_names != config.feature_names:

            raise AnomalyScoringError(
                "Model feature ordering mismatch"
            )

        if metadata.feature_profile != config.profile.value:

            raise AnomalyScoringError(
                "Model feature profile mismatch"
            )

        try:

            check_is_fitted(estimator)

        except NotFittedError as error:

            raise AnomalyScoringError(
                "Model has not been fitted"
            ) from error

        if estimator.n_features_in_ != config.feature_count:

            raise AnomalyScoringError(
                "Estimator feature count mismatch"
            )

        if len(estimator.estimators_) != metadata.estimator_count:

            raise AnomalyScoringError(
                "Estimator count mismatch"
            )

        if (
            not math.isfinite(float(estimator.offset_))
            or float(estimator.offset_) != metadata.decision_offset
        ):

            raise AnomalyScoringError(
                "Estimator decision threshold mismatch"
            )

    def score(
        self,
        matrix,
        observation_source
    ):

        if (
            type(observation_source) is not str
            or observation_source not in self.ALLOWED_SOURCES
        ):

            raise ValueError(
                "Unsupported observation source"
            )

        self._validate_model()

        model = self.trained_model

        validate_model_input(
            matrix,
            model.feature_config,
            minimum_rows=1,
            maximum_rows=self.maximum_scoring_rows
        )

        started = time.perf_counter()

        values = np.array(
            matrix.values,
            dtype=np.float64,
            copy=True,
            order="C"
        )

        try:

            raw_scores = model.estimator.score_samples(
                values
            )

        except (ValueError, RuntimeError) as error:

            raise AnomalyScoringError(
                "Anomaly scoring failed"
            ) from error

        decision_scores = (
            raw_scores
            - model.metadata.decision_offset
        )

        if (
            raw_scores.shape != (matrix.row_count,)
            or decision_scores.shape != (matrix.row_count,)
        ):

            raise AnomalyScoringError(
                "Unexpected score dimensions"
            )

        if (
            not np.isfinite(raw_scores).all()
            or not np.isfinite(decision_scores).all()
        ):

            raise AnomalyScoringError(
                "Model produced non-finite scores"
            )

        results = []

        for index in range(matrix.row_count):

            decision = float(
                decision_scores[index]
            )

            classification = (
                AnomalyClassification.ANOMALOUS
                if decision < 0
                else AnomalyClassification.NORMAL
            )

            result = AnomalyResult(
                metric_id=matrix.metric_ids[index],
                run_id=matrix.run_ids[index],
                model_id=model.metadata.model_id,
                training_source=(
                    model.metadata.training_source
                ),
                observation_source=observation_source,
                feature_names=matrix.feature_names,
                feature_values=tuple(
                    float(value)
                    for value in values[index]
                ),
                raw_score=float(raw_scores[index]),
                decision_score=decision,
                anomaly_margin=max(0.0, -decision),
                classification=classification
            )

            results.append(result)

        return AnomalyBatchResult(
            model_id=model.metadata.model_id,
            results=tuple(results),
            scoring_duration_seconds=(
                time.perf_counter() - started
            )
        )
