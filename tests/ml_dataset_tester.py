"""Regression tests for ML datasets and numerical preprocessing."""

import unittest

from collections import Counter
from dataclasses import replace

import numpy as np

from ml_engine.dataset_config import DatasetConfig

from ml_engine.dataset_builder import (
    DatasetBuilder,
    DatasetBuildError
)

from ml_engine.preprocessing import (
    FeaturePreprocessor,
    PreprocessingError
)

from ml_engine.synthetic_dataset import (
    SyntheticDatasetGenerator,
    SYNTHETIC_PROFILES
)


class DatasetTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        observations = SyntheticDatasetGenerator().generate(100)

        cls.features = tuple(
            item.feature
            for item in observations
        )

        cls.config = DatasetConfig(
            maximum_training_rows_per_session=50
        )

        cls.builder = DatasetBuilder(
            dataset_config=cls.config
        )

        cls.partition = cls.builder.build(cls.features)

    def test_session_separation(self):

        self.assertFalse(
            set(self.partition.training_sessions)
            & set(self.partition.testing_sessions)
        )

    def test_observation_separation(self):

        training = {
            feature.metric_id
            for feature in self.partition.training
        }

        testing = {
            feature.metric_id
            for feature in self.partition.testing
        }

        self.assertFalse(training & testing)

    def test_accounting(self):

        self.assertEqual(
            self.partition.retained_count
            + self.partition.excluded_training_rows,
            len(self.features)
        )

    def test_training_cap(self):

        counts = Counter(
            feature.run_id
            for feature in self.partition.training
        )

        self.assertLessEqual(max(counts.values()), 50)

    def test_test_partition_preserved(self):

        counts = Counter(
            feature.run_id
            for feature in self.partition.testing
        )

        self.assertTrue(
            all(value == 100 for value in counts.values())
        )

    def test_reproducibility(self):

        self.assertEqual(
            self.builder.build(self.features),
            self.partition
        )

    def test_input_order_independence(self):

        self.assertEqual(
            self.builder.build(
                tuple(reversed(self.features))
            ),
            self.partition
        )

    def test_empty_dataset(self):

        with self.assertRaises(DatasetBuildError):

            self.builder.build(())

    def test_duplicate_identifiers(self):

        with self.assertRaises(DatasetBuildError):

            self.builder.build(
                self.features + (self.features[0],)
            )

    def test_insufficient_sessions(self):

        with self.assertRaises(DatasetBuildError):

            self.builder.build(self.features[:100])

    def test_insufficient_training_rows(self):

        builder = DatasetBuilder(
            dataset_config=DatasetConfig(
                minimum_training_rows=1000
            )
        )

        with self.assertRaises(DatasetBuildError):

            builder.build(self.features)

    def test_invalid_test_fraction(self):

        for value in (
            0, 1, True, float("nan"),
            float("inf"), 10**1000
        ):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    DatasetConfig(test_fraction=value)


class PreprocessingTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.features = tuple(
            item.feature
            for item in SyntheticDatasetGenerator().generate(100)
        )

        cls.partition = DatasetBuilder().build(cls.features)

        cls.processor = FeaturePreprocessor()

        cls.prepared = cls.processor.prepare(cls.partition)

    def test_matrix_dimensions(self):

        self.assertEqual(
            self.prepared.training.values.shape,
            (self.partition.training_count, 3)
        )

    def test_numeric_type(self):

        self.assertEqual(
            self.prepared.training.values.dtype,
            np.float64
        )

    def test_finite_values(self):

        self.assertTrue(
            np.isfinite(self.prepared.training.values).all()
        )

    def test_non_negative_values(self):

        self.assertTrue(
            np.all(self.prepared.training.values >= 0)
        )

    def test_read_only_matrix(self):

        matrix = self.prepared.training.values

        self.assertFalse(matrix.flags.writeable)

        with self.assertRaises(ValueError):

            matrix[0, 0] = 999

    def test_cannot_enable_writes(self):

        with self.assertRaises(ValueError):

            self.prepared.training.values.setflags(
                write=True
            )

    def test_evidence_identifiers(self):

        self.assertEqual(
            self.prepared.training.metric_ids,
            tuple(
                item.metric_id
                for item in self.partition.training
            )
        )

    def test_original_values(self):

        expected = np.asarray([
            item.values
            for item in self.partition.training
        ])

        np.testing.assert_array_equal(
            self.prepared.training.values,
            expected
        )

    def test_empty_input(self):

        with self.assertRaises(PreprocessingError):

            self.processor.transform(())

    def test_duplicate_input(self):

        with self.assertRaises(PreprocessingError):

            self.processor.transform(
                (self.features[0], self.features[0])
            )

    def test_session_leakage(self):

        forged = replace(
            self.partition,
            testing=self.partition.training
        )

        with self.assertRaises(PreprocessingError):

            self.processor.prepare(forged)

    def test_invalid_accounting(self):

        forged = replace(
            self.partition,
            original_count=99999
        )

        with self.assertRaises(PreprocessingError):

            self.processor.prepare(forged)

    def test_negative_partition_counter(self):

        forged = replace(
            self.partition,
            excluded_training_rows=-1
        )

        with self.assertRaises(PreprocessingError):

            self.processor.prepare(forged)


class SyntheticDatasetTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.generator = SyntheticDatasetGenerator()

        cls.observations = cls.generator.generate()

    def test_dataset_size(self):

        self.assertEqual(len(self.observations), 800)

    def test_balanced_labels(self):

        self.assertEqual(
            Counter(
                item.label
                for item in self.observations
            ),
            {0: 400, 1: 400}
        )

    def test_category_distribution(self):

        counts = Counter(
            item.category
            for item in self.observations
        )

        self.assertEqual(len(counts), 8)

        self.assertTrue(
            all(value == 100 for value in counts.values())
        )

    def test_source_identity(self):

        self.assertTrue(
            all(
                item.source == "synthetic"
                for item in self.observations
            )
        )

    def test_reproducibility(self):

        self.assertEqual(
            self.observations,
            self.generator.generate()
        )

    def test_seed_variation(self):

        self.assertNotEqual(
            self.observations,
            SyntheticDatasetGenerator(99).generate()
        )

    def test_invalid_size(self):

        for value in (0, -1, True, 100000):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    self.generator.generate(value)

    def test_invalid_seed(self):

        for value in (-1, True, 2**32):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    SyntheticDatasetGenerator(value)

    def test_profile_configuration_immutable(self):

        with self.assertRaises(TypeError):

            SYNTHETIC_PROFILES["idle"] = (0, 0, 0, 0, 0)


if __name__ == "__main__":

    unittest.main(verbosity=2)
