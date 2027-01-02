"""Session-aware evaluation of historical network behavior."""

from dataclasses import dataclass

from ml_engine.feature_config import FeatureConfig
from ml_engine.dataset_config import DatasetConfig
from ml_engine.model_config import ModelConfig

from ml_engine.historical_loader import HistoricalFeatureLoader
from ml_engine.dataset_builder import DatasetBuilder
from ml_engine.dataset_model import DatasetPartition
from ml_engine.preprocessing import FeaturePreprocessor

from ml_engine.model_trainer import (
    AnomalyModelTrainer,
    TrainedAnomalyModel
)

from ml_engine.anomaly_scorer import AnomalyScorer
from ml_engine.anomaly_result import AnomalyBatchResult


@dataclass(frozen=True, slots=True)
class SessionEvaluation:

    run_id: int

    total_observations: int

    normal_observations: int

    anomalous_observations: int

    minimum_decision_score: float

    maximum_decision_score: float

    @property
    def anomaly_rate(self):

        return (
            self.anomalous_observations
            / self.total_observations
            * 100
        )


@dataclass(frozen=True, slots=True, eq=False)
class HistoricalEvaluationResult:

    trained_model: TrainedAnomalyModel

    partition: DatasetPartition

    training_batch: AnomalyBatchResult

    testing_batch: AnomalyBatchResult

    sessions: tuple[SessionEvaluation, ...]

    accepted_features: int

    rejected_features: int


class HistoricalModelEvaluator:

    def __init__(
        self,
        feature_config=None,
        dataset_config=None,
        model_config=None
    ):

        self.feature_config = (
            FeatureConfig()
            if feature_config is None
            else feature_config
        )

        self.dataset_config = (
            DatasetConfig()
            if dataset_config is None
            else dataset_config
        )

        self.model_config = (
            ModelConfig()
            if model_config is None
            else model_config
        )

        for value, expected in (
            (self.feature_config, FeatureConfig),
            (self.dataset_config, DatasetConfig),
            (self.model_config, ModelConfig)
        ):

            if not isinstance(value, expected):

                raise ValueError(
                    "Invalid historical evaluation configuration"
                )

    def evaluate(self):

        historical = HistoricalFeatureLoader(
            self.feature_config
        ).load()

        partition = DatasetBuilder(
            self.feature_config,
            self.dataset_config
        ).build(historical.features)

        prepared = FeaturePreprocessor(
            self.feature_config
        ).prepare(partition)

        trainer = AnomalyModelTrainer(
            self.feature_config,
            self.model_config
        )

        trained = trainer.train(
            prepared.training,
            training_source="historical"
        )

        scorer = AnomalyScorer(trained)

        training_batch = scorer.score(
            prepared.training,
            observation_source="historical"
        )

        testing_batch = scorer.score(
            prepared.testing,
            observation_source="historical"
        )

        grouped = {}

        for result in testing_batch.results:

            grouped.setdefault(
                result.run_id,
                []
            ).append(result)

        sessions = []

        for run_id, results in sorted(grouped.items()):

            anomalous = sum(
                result.is_anomalous
                for result in results
            )

            sessions.append(
                SessionEvaluation(
                    run_id=run_id,
                    total_observations=len(results),
                    normal_observations=(
                        len(results) - anomalous
                    ),
                    anomalous_observations=anomalous,
                    minimum_decision_score=min(
                        result.decision_score
                        for result in results
                    ),
                    maximum_decision_score=max(
                        result.decision_score
                        for result in results
                    )
                )
            )

        if sum(
            session.total_observations
            for session in sessions
        ) != testing_batch.total_count:

            raise RuntimeError(
                "Historical session accounting mismatch"
            )

        return HistoricalEvaluationResult(
            trained_model=trained,
            partition=partition,
            training_batch=training_batch,
            testing_batch=testing_batch,
            sessions=tuple(sessions),
            accepted_features=historical.accepted_count,
            rejected_features=historical.rejected_count
        )
