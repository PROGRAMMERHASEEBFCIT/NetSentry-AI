"""Regression tests for anomaly model configuration and training."""

import unittest
from dataclasses import replace, FrozenInstanceError

import numpy as np

from ml_engine.feature_config import FeatureConfig
from ml_engine.model_config import ModelConfig
from ml_engine.model_input_validator import (
    ModelInputError,
    validate_model_input
)
from ml_engine.model_trainer import (
    AnomalyModelTrainer,
    ModelTrainingError
)
from ml_engine.preprocessing import FeaturePreprocessor
from ml_engine.synthetic_dataset import SyntheticDatasetGenerator


class ModelConfigTests(unittest.TestCase):

    def test_defaults(self):
        config = ModelConfig()
        self.assertEqual(config.n_estimators, 100)
        self.assertEqual(config.contamination, 0.05)
        self.assertEqual(config.random_seed, 42)
        self.assertEqual(config.n_jobs, 1)

    def test_immutable(self):
        config = ModelConfig()
        with self.assertRaises(FrozenInstanceError):
            config.n_estimators = 200

    def test_invalid_configurations(self):
        cases = [
            {"n_estimators": 0},
            {"n_estimators": True},
            {"n_estimators": 501},
            {"contamination": 0},
            {"contamination": 0.51},
            {"contamination": float("nan")},
            {"contamination": float("inf")},
            {"contamination": 10**1000},
            {"random_seed": -1},
            {"random_seed": 2**32},
            {"max_samples": 15},
            {"max_samples": 4097},
            {"minimum_training_rows": 0},
            {"maximum_training_rows": 50},
            {"n_jobs": -1},
            {"n_jobs": 5}
        ]
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    ModelConfig(**case)

    def test_sample_limit(self):
        config = ModelConfig()
        self.assertEqual(
            config.estimator_parameters(100)["max_samples"],
            100
        )
        self.assertEqual(
            config.estimator_parameters(400)["max_samples"],
            256
        )

    def test_training_size_limits(self):
        for rows in (0, 99, 100001, True):
            with self.subTest(rows=rows):
                with self.assertRaises(ValueError):
                    ModelConfig().estimator_parameters(rows)


class ModelTrainingTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        observations = SyntheticDatasetGenerator(42).generate(30)
        features = tuple(
            item.feature
            for item in observations
            if item.label == 0
        )
        cls.matrix = FeaturePreprocessor().transform(features)
        cls.config = FeatureConfig()
        cls.trainer = AnomalyModelTrainer()
        cls.model = cls.trainer.train(cls.matrix, "synthetic")

    def test_training_accounting(self):
        self.assertEqual(self.model.metadata.training_rows, 120)

    def test_tree_count(self):
        self.assertEqual(len(self.model.estimator.estimators_), 100)

    def test_feature_count(self):
        self.assertEqual(self.model.estimator.n_features_in_, 3)

    def test_feature_order(self):
        self.assertEqual(
            self.model.metadata.feature_names,
            self.matrix.feature_names
        )

    def test_training_source(self):
        self.assertEqual(
            self.model.metadata.training_source,
            "synthetic"
        )

    def test_invalid_source(self):
        with self.assertRaises(ValueError):
            self.trainer.train(self.matrix, "unknown")

    def test_invalid_matrix(self):
        with self.assertRaises(ModelInputError):
            self.trainer.train(None, "synthetic")

    def test_finite_offset(self):
        self.assertTrue(
            np.isfinite(self.model.metadata.decision_offset)
        )

    def test_training_scores_finite(self):
        scores = self.model.estimator.decision_function(
            self.matrix.values
        )
        self.assertTrue(np.isfinite(scores).all())

    def test_reproducibility(self):
        second = self.trainer.train(self.matrix, "synthetic")
        np.testing.assert_array_equal(
            self.model.estimator.decision_function(
                self.matrix.values
            ),
            second.estimator.decision_function(
                self.matrix.values
            )
        )
        self.assertNotEqual(
            self.model.metadata.model_id,
            second.metadata.model_id
        )

    def test_constant_training_rejected(self):
        matrix = replace(
            self.matrix,
            values=np.zeros_like(self.matrix.values)
        )
        with self.assertRaises(ModelTrainingError):
            self.trainer.train(matrix, "synthetic")

    def test_original_data_preserved(self):
        original = self.matrix.values.copy()
        self.trainer.train(self.matrix, "synthetic")
        np.testing.assert_array_equal(
            original,
            self.matrix.values
        )

    def test_invalid_numeric_values(self):
        for value in (-1, np.nan, np.inf, 1e31):
            with self.subTest(value=value):
                values = self.matrix.values.copy()
                values[0, 0] = value
                matrix = replace(self.matrix, values=values)
                with self.assertRaises(ModelInputError):
                    validate_model_input(matrix, self.config)

    def test_invalid_dtype(self):
        matrix = replace(
            self.matrix,
            values=self.matrix.values.astype(np.float32)
        )
        with self.assertRaises(ModelInputError):
            validate_model_input(matrix, self.config)

    def test_invalid_dimensions(self):
        matrix = replace(
            self.matrix,
            values=self.matrix.values[:, 0]
        )
        with self.assertRaises(ModelInputError):
            validate_model_input(matrix, self.config)

    def test_invalid_feature_order(self):
        matrix = replace(
            self.matrix,
            feature_names=tuple(reversed(self.matrix.feature_names))
        )
        with self.assertRaises(ModelInputError):
            validate_model_input(matrix, self.config)

    def test_duplicate_metric_ids(self):
        matrix = replace(
            self.matrix,
            metric_ids=(1,) * self.matrix.row_count
        )
        with self.assertRaises(ModelInputError):
            validate_model_input(matrix, self.config)

    def test_invalid_run_ids(self):
        matrix = replace(
            self.matrix,
            run_ids=(0,) * self.matrix.row_count
        )
        with self.assertRaises(ModelInputError):
            validate_model_input(matrix, self.config)

    def test_identifier_count_mismatch(self):
        matrix = replace(self.matrix, metric_ids=())
        with self.assertRaises(ModelInputError):
            validate_model_input(matrix, self.config)


if __name__ == "__main__":
    unittest.main()
