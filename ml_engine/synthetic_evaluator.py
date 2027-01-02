"""Reproducible controlled evaluation of local anomaly models."""

from dataclasses import dataclass

from ml_engine.synthetic_dataset import (
    SyntheticDatasetGenerator
)

from ml_engine.feature_config import FeatureConfig

from ml_engine.model_config import ModelConfig

from ml_engine.preprocessing import FeaturePreprocessor

from ml_engine.model_trainer import (
    AnomalyModelTrainer,
    TrainedAnomalyModel
)

from ml_engine.anomaly_scorer import AnomalyScorer

from ml_engine.anomaly_result import AnomalyBatchResult

from ml_engine.evaluation_metrics import (
    EvaluationMetrics,
    evaluate_synthetic_batch
)


@dataclass(frozen=True, slots=True)
class CategoryEvaluation:

    category: str

    expected_label: int

    observations: int

    predicted_normal: int

    predicted_anomalous: int

    @property
    def anomaly_rate(self):

        return (
            self.predicted_anomalous
            / self.observations
        )


@dataclass(frozen=True, slots=True, eq=False)
class SyntheticEvaluationResult:

    trained_model: TrainedAnomalyModel

    batch: AnomalyBatchResult

    metrics: EvaluationMetrics

    categories: tuple[CategoryEvaluation, ...]

    training_seed: int

    testing_seed: int

    training_count: int

    testing_count: int


class SyntheticModelEvaluator:

    def __init__(self, model_config=None):

        self.model_config = (
            ModelConfig()
            if model_config is None
            else model_config
        )

        if not isinstance(
            self.model_config,
            ModelConfig
        ):

            raise ValueError(
                "Invalid model configuration"
            )

    def evaluate(
        self,
        training_seed=42,
        testing_seed=2027,
        rows_per_category=100
    ):

        if training_seed == testing_seed:

            raise ValueError(
                "Training and testing seeds must differ"
            )

        if (
            type(rows_per_category) is not int
            or not 25 <= rows_per_category <= 1000
        ):

            raise ValueError(
                "Invalid observations per category"
            )

        training_data = SyntheticDatasetGenerator(
            training_seed
        ).generate(rows_per_category)

        testing_data = SyntheticDatasetGenerator(
            testing_seed
        ).generate(rows_per_category)

        normal_training = tuple(
            observation.feature
            for observation in training_data
            if observation.label == 0
        )

        testing_features = tuple(
            observation.feature
            for observation in testing_data
        )

        feature_config = FeatureConfig()

        preprocessor = FeaturePreprocessor(
            feature_config
        )

        training_matrix = preprocessor.transform(
            normal_training
        )

        testing_matrix = preprocessor.transform(
            testing_features
        )

        trainer = AnomalyModelTrainer(
            feature_config,
            self.model_config
        )

        trained = trainer.train(
            training_matrix,
            training_source="synthetic"
        )

        batch = AnomalyScorer(trained).score(
            testing_matrix,
            observation_source="synthetic"
        )

        metrics = evaluate_synthetic_batch(
            batch,
            testing_data
        )

        grouped = {}

        for observation, result in zip(
            testing_data,
            batch.results
        ):

            category = observation.category

            if category not in grouped:

                grouped[category] = {
                    "label": observation.label,
                    "total": 0,
                    "anomalous": 0
                }

            group = grouped[category]

            if group["label"] != observation.label:

                raise ValueError(
                    "Inconsistent category labels"
                )

            group["total"] += 1

            group["anomalous"] += int(
                result.is_anomalous
            )

        categories = tuple(
            CategoryEvaluation(
                category=category,
                expected_label=group["label"],
                observations=group["total"],
                predicted_normal=(
                    group["total"]
                    - group["anomalous"]
                ),
                predicted_anomalous=group["anomalous"]
            )
            for category, group in sorted(
                grouped.items()
            )
        )

        return SyntheticEvaluationResult(
            trained_model=trained,
            batch=batch,
            metrics=metrics,
            categories=categories,
            training_seed=training_seed,
            testing_seed=testing_seed,
            training_count=training_matrix.row_count,
            testing_count=testing_matrix.row_count
        )
