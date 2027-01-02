"""Regression tests for controlled anomaly evaluation."""

import unittest

from dataclasses import replace
from unittest.mock import patch
from types import SimpleNamespace

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score
)

from ml_engine.evaluation_metrics import (
    EvaluationError,
    evaluate_predictions,
    evaluate_synthetic_batch
)

from ml_engine.synthetic_evaluator import SyntheticModelEvaluator
from ml_engine.synthetic_dataset import SyntheticDatasetGenerator
from ml_engine.historical_evaluator import HistoricalModelEvaluator


class EvaluationMetricsTests(unittest.TestCase):

    def setUp(self):
        self.labels = [0, 0, 0, 0, 1, 1, 1, 1]
        self.predictions = [0, 0, 0, 1, 1, 1, 1, 0]
        self.metrics = evaluate_predictions(
            self.labels,
            self.predictions
        )

    def test_confusion_matrix(self):
        self.assertEqual(
            self.metrics.confusion_matrix,
            ((3, 1), (1, 3))
        )

    def test_accuracy(self):
        self.assertEqual(self.metrics.accuracy, 0.75)

    def test_precision(self):
        self.assertEqual(self.metrics.precision, 0.75)

    def test_recall(self):
        self.assertEqual(self.metrics.recall, 0.75)

    def test_f1(self):
        self.assertEqual(self.metrics.f1_score, 0.75)

    def test_specificity(self):
        self.assertEqual(self.metrics.specificity, 0.75)

    def test_false_positive_rate(self):
        self.assertEqual(
            self.metrics.false_positive_rate,
            0.25
        )

    def test_false_negative_rate(self):
        self.assertEqual(
            self.metrics.false_negative_rate,
            0.25
        )

    def test_balanced_accuracy(self):
        self.assertEqual(
            self.metrics.balanced_accuracy,
            0.75
        )

    def test_sklearn_consistency(self):
        for actual, expected in (
            (
                self.metrics.accuracy,
                accuracy_score(self.labels, self.predictions)
            ),
            (
                self.metrics.precision,
                precision_score(self.labels, self.predictions)
            ),
            (
                self.metrics.recall,
                recall_score(self.labels, self.predictions)
            ),
            (
                self.metrics.f1_score,
                f1_score(self.labels, self.predictions)
            )
        ):
            self.assertAlmostEqual(actual, expected)

    def test_perfect_predictions(self):
        metrics = evaluate_predictions([0, 1], [0, 1])
        self.assertEqual(metrics.accuracy, 1.0)
        self.assertEqual(metrics.f1_score, 1.0)

    def test_zero_denominator(self):
        metrics = evaluate_predictions([0, 0], [0, 0])
        self.assertEqual(metrics.precision, 0.0)
        self.assertEqual(metrics.recall, 0.0)

    def test_invalid_inputs(self):
        cases = [
            ([], []),
            ([0, 1], [0]),
            ([0, 2], [0, 1]),
            ([True, 1], [0, 1]),
            ([0, 1], [0, -1])
        ]
        for labels, predictions in cases:
            with self.subTest(labels=labels):
                with self.assertRaises(EvaluationError):
                    evaluate_predictions(labels, predictions)


class SyntheticEvaluationTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.evaluator = SyntheticModelEvaluator()
        cls.result = cls.evaluator.evaluate(
            rows_per_category=30
        )

    def test_normal_training_count(self):
        self.assertEqual(self.result.training_count, 120)

    def test_testing_count(self):
        self.assertEqual(self.result.testing_count, 240)

    def test_category_count(self):
        self.assertEqual(len(self.result.categories), 8)

    def test_category_accounting(self):
        self.assertEqual(
            sum(
                item.observations
                for item in self.result.categories
            ),
            self.result.testing_count
        )

    def test_confusion_accounting(self):
        metrics = self.result.metrics
        self.assertEqual(
            metrics.true_positives + metrics.false_negatives,
            120
        )
        self.assertEqual(
            metrics.true_negatives + metrics.false_positives,
            120
        )

    def test_equal_seeds_rejected(self):
        with self.assertRaises(ValueError):
            self.evaluator.evaluate(
                training_seed=42,
                testing_seed=42
            )

    def test_invalid_category_size(self):
        with self.assertRaises(ValueError):
            self.evaluator.evaluate(rows_per_category=0)

    def test_reproducible_metrics(self):
        second = self.evaluator.evaluate(rows_per_category=30)
        self.assertEqual(
            self.result.metrics,
            second.metrics
        )

    def test_source_mismatch(self):
        observations = list(
            SyntheticDatasetGenerator(2027).generate(30)
        )
        observations[0] = replace(
            observations[0],
            source="historical"
        )
        with self.assertRaises(EvaluationError):
            evaluate_synthetic_batch(
                self.result.batch,
                observations
            )

    def test_observation_order_mismatch(self):
        observations = tuple(reversed(
            SyntheticDatasetGenerator(2027).generate(30)
        ))
        with self.assertRaises(EvaluationError):
            evaluate_synthetic_batch(
                self.result.batch,
                observations
            )


class HistoricalEvaluationTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        observations = SyntheticDatasetGenerator(42).generate(100)

        features = tuple(
            item.feature
            for item in observations
        )

        fixture = SimpleNamespace(
            features=features,
            accepted_count=len(features),
            rejected_count=0
        )

        with patch(
            "ml_engine.historical_evaluator.HistoricalFeatureLoader"
        ) as loader:

            loader.return_value.load.return_value = fixture

            cls.result = HistoricalModelEvaluator().evaluate()

    def test_session_separation(self):
        self.assertFalse(
            set(self.result.partition.training_sessions)
            & set(self.result.partition.testing_sessions)
        )

    def test_metric_separation(self):
        training = {
            item.metric_id
            for item in self.result.training_batch.results
        }
        testing = {
            item.metric_id
            for item in self.result.testing_batch.results
        }
        self.assertFalse(training & testing)

    def test_session_accounting(self):
        self.assertEqual(
            sum(
                item.total_observations
                for item in self.result.sessions
            ),
            self.result.testing_batch.total_count
        )

    def test_anomaly_accounting(self):
        self.assertEqual(
            sum(
                item.anomalous_observations
                for item in self.result.sessions
            ),
            self.result.testing_batch.anomalous_count
        )

    def test_model_identity(self):
        self.assertEqual(
            self.result.training_batch.model_id,
            self.result.testing_batch.model_id
        )


if __name__ == "__main__":
    unittest.main()
