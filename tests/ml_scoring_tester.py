"""Regression tests for anomaly scoring and evidence generation."""

import json
import unittest

from dataclasses import replace, FrozenInstanceError

import numpy as np

from sklearn.ensemble import IsolationForest

from ml_engine.synthetic_dataset import SyntheticDatasetGenerator
from ml_engine.preprocessing import FeaturePreprocessor
from ml_engine.model_trainer import AnomalyModelTrainer
from ml_engine.model_input_validator import ModelInputError
from ml_engine.anomaly_scorer import (
    AnomalyScorer,
    AnomalyScoringError
)


class AnomalyScoringTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        training = SyntheticDatasetGenerator(42).generate(30)
        testing = SyntheticDatasetGenerator(2027).generate(30)

        preprocessor = FeaturePreprocessor()

        training_matrix = preprocessor.transform(tuple(
            item.feature
            for item in training
            if item.label == 0
        ))

        cls.matrix = preprocessor.transform(tuple(
            item.feature for item in testing
        ))

        cls.model = AnomalyModelTrainer().train(
            training_matrix,
            "synthetic"
        )

        cls.scorer = AnomalyScorer(cls.model)

        cls.batch = cls.scorer.score(
            cls.matrix,
            "synthetic"
        )

    def test_total_count(self):
        self.assertEqual(self.batch.total_count, 240)

    def test_classification_accounting(self):
        self.assertEqual(
            self.batch.normal_count + self.batch.anomalous_count,
            self.batch.total_count
        )

    def test_metric_identity(self):
        self.assertEqual(
            tuple(item.metric_id for item in self.batch.results),
            self.matrix.metric_ids
        )

    def test_session_identity(self):
        self.assertEqual(
            tuple(item.run_id for item in self.batch.results),
            self.matrix.run_ids
        )

    def test_model_identity(self):
        self.assertTrue(all(
            item.model_id == self.model.metadata.model_id
            for item in self.batch.results
        ))

    def test_prediction_consistency(self):
        expected = self.model.estimator.predict(
            self.matrix.values
        )
        actual = np.array([
            -1 if item.is_anomalous else 1
            for item in self.batch.results
        ])
        np.testing.assert_array_equal(expected, actual)

    def test_score_consistency(self):
        expected = self.model.estimator.decision_function(
            self.matrix.values
        )
        actual = np.array([
            item.decision_score
            for item in self.batch.results
        ])
        np.testing.assert_allclose(
            expected,
            actual,
            rtol=0,
            atol=1e-12
        )

    def test_anomaly_margin(self):
        for item in self.batch.results:
            self.assertEqual(
                item.anomaly_margin,
                max(0.0, -item.decision_score)
            )

    def test_anomaly_filtering(self):
        self.assertTrue(all(
            item.is_anomalous
            for item in self.batch.anomalies
        ))

    def test_anomaly_ranking(self):
        self.assertEqual(
            list(self.batch.anomalies),
            sorted(
                self.batch.anomalies,
                key=lambda item: (
                    item.decision_score,
                    item.metric_id
                )
            )
        )

    def test_json_serialization(self):
        for item in self.batch.results:
            decoded = json.loads(json.dumps(
                item.to_dict(),
                allow_nan=False
            ))
            self.assertEqual(
                decoded["metric_id"],
                item.metric_id
            )

    def test_immutable_result(self):
        with self.assertRaises(FrozenInstanceError):
            self.batch.results[0].decision_score = 999.0

    def test_invalid_model(self):
        with self.assertRaises(ValueError):
            AnomalyScorer(None)

    def test_invalid_row_limit(self):
        with self.assertRaises(ValueError):
            AnomalyScorer(self.model, 0)

    def test_invalid_source(self):
        with self.assertRaises(ValueError):
            self.scorer.score(self.matrix, "unknown")

    def test_invalid_matrix(self):
        with self.assertRaises(ModelInputError):
            self.scorer.score(None, "synthetic")

    def test_scoring_limit(self):
        with self.assertRaises(ModelInputError):
            AnomalyScorer(
                self.model,
                maximum_scoring_rows=1
            ).score(self.matrix, "synthetic")

    def test_unfitted_model(self):
        model = replace(
            self.model,
            estimator=IsolationForest()
        )
        with self.assertRaises(AnomalyScoringError):
            AnomalyScorer(model)

    def test_invalid_model_schema(self):
        model = replace(
            self.model,
            metadata=replace(
                self.model.metadata,
                model_schema_version=999
            )
        )
        with self.assertRaises(AnomalyScoringError):
            AnomalyScorer(model)

    def test_invalid_threshold(self):
        model = replace(
            self.model,
            metadata=replace(
                self.model.metadata,
                decision_offset=999.0
            )
        )
        with self.assertRaises(AnomalyScoringError):
            AnomalyScorer(model)

    def test_nonfinite_input(self):
        values = self.matrix.values.copy()
        values[0, 0] = np.nan
        with self.assertRaises(ModelInputError):
            self.scorer.score(
                replace(self.matrix, values=values),
                "synthetic"
            )

    def test_feature_order_mismatch(self):
        matrix = replace(
            self.matrix,
            feature_names=tuple(
                reversed(self.matrix.feature_names)
            )
        )
        with self.assertRaises(ModelInputError):
            self.scorer.score(matrix, "synthetic")


if __name__ == "__main__":
    unittest.main()
