"""Regression tests for network ML feature engineering."""

import unittest

from dataclasses import replace, FrozenInstanceError

from ml_engine.feature_config import (
    FeatureConfig,
    FeatureProfile
)

from ml_engine.feature_extractor import FeatureExtractor

from ml_engine.feature_validator import (
    FeatureValidationError,
    validate_feature
)


class FeatureConfigurationTests(unittest.TestCase):

    def test_core_dimensions(self):

        self.assertEqual(
            FeatureConfig().feature_count, 3
        )

    def test_extended_dimensions(self):

        config = FeatureConfig(
            profile=FeatureProfile.EXTENDED
        )

        self.assertEqual(config.feature_count, 9)

    def test_feature_ordering(self):

        core = FeatureConfig()

        extended = FeatureConfig(
            profile=FeatureProfile.EXTENDED
        )

        self.assertEqual(
            extended.feature_names[:3],
            core.feature_names
        )

    def test_invalid_profile(self):

        with self.assertRaises(ValueError):

            FeatureConfig(profile="invalid")

    def test_invalid_duration(self):

        for value in (
            0, -1, True, float("nan"),
            float("inf"), 10**1000
        ):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    FeatureConfig(
                        minimum_window_seconds=value
                    )

    def test_invalid_dataset_limit(self):

        for value in (0, -1, True, 1000001):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    FeatureConfig(
                        maximum_dataset_rows=value
                    )


class FeatureExtractionTests(unittest.TestCase):

    def setUp(self):

        self.extractor = FeatureExtractor()

        self.sample = {
            "metric_id": 1,
            "run_id": 1,
            "window_start": "2027-01-01T00:00:00+00:00",
            "window_end": "2027-01-01T00:00:03+00:00",
            "duration_seconds": 3.0,
            "packet_count": 300,
            "byte_count": 240000
        }

    def test_core_calculation(self):

        feature = self.extractor.extract(**self.sample)

        self.assertEqual(
            feature.values,
            (100.0, 80000.0, 800.0)
        )

    def test_idle_traffic(self):

        feature = self.extractor.extract(
            **(self.sample | {
                "packet_count": 0,
                "byte_count": 0
            })
        )

        self.assertEqual(
            feature.values,
            (0.0, 0.0, 0.0)
        )

    def test_immutable_record(self):

        feature = self.extractor.extract(**self.sample)

        with self.assertRaises(FrozenInstanceError):

            feature.packet_count = 10

    def test_serialization(self):

        feature = self.extractor.extract(**self.sample)

        self.assertEqual(
            feature.to_dict()["values"],
            [100.0, 80000.0, 800.0]
        )

    def test_evidence_identity(self):

        feature = self.extractor.extract(**self.sample)

        self.assertEqual(feature.metric_id, 1)

        self.assertEqual(feature.run_id, 1)

    def test_invalid_packet_counts(self):

        for value in (-1, True, 1.5, 2**63):

            with self.subTest(value=value):

                with self.assertRaises(FeatureValidationError):

                    self.extractor.extract(
                        **(self.sample | {
                            "packet_count": value
                        })
                    )

    def test_invalid_byte_counts(self):

        for value in (-1, True, 1.5, 2**63):

            with self.subTest(value=value):

                with self.assertRaises(FeatureValidationError):

                    self.extractor.extract(
                        **(self.sample | {
                            "byte_count": value
                        })
                    )

    def test_invalid_durations(self):

        for value in (
            0, -1, 0.5, True,
            float("nan"), float("inf"), 10**1000
        ):

            with self.subTest(value=value):

                with self.assertRaises(FeatureValidationError):

                    self.extractor.extract(
                        **(self.sample | {
                            "duration_seconds": value
                        })
                    )

    def test_empty_traffic_with_bytes(self):

        with self.assertRaises(FeatureValidationError):

            self.extractor.extract(
                **(self.sample | {"packet_count": 0})
            )

    def test_invalid_timestamp(self):

        with self.assertRaises(FeatureValidationError):

            self.extractor.extract(
                **(self.sample | {
                    "window_start": "invalid"
                })
            )

    def test_naive_timestamp(self):

        with self.assertRaises(FeatureValidationError):

            self.extractor.extract(
                **(self.sample | {
                    "window_start": "2027-01-01T00:00:00"
                })
            )

    def test_duration_mismatch(self):

        with self.assertRaises(FeatureValidationError):

            self.extractor.extract(
                **(self.sample | {
                    "duration_seconds": 2.0
                })
            )

    def test_invalid_identifiers(self):

        for name in ("metric_id", "run_id"):

            with self.subTest(name=name):

                with self.assertRaises(FeatureValidationError):

                    self.extractor.extract(
                        **(self.sample | {name: 0})
                    )

    def test_corrupted_dimensions(self):

        feature = self.extractor.extract(**self.sample)

        with self.assertRaises(FeatureValidationError):

            validate_feature(
                replace(feature, values=(1.0,))
            )

    def test_corrupted_values(self):

        feature = self.extractor.extract(**self.sample)

        for values in (
            (1.0, 2.0, 3.0),
            (float("nan"), 2.0, 3.0),
            (float("inf"), 2.0, 3.0),
            (-1.0, 2.0, 3.0),
            (10**1000, 2.0, 3.0)
        ):

            with self.subTest(values=values):

                with self.assertRaises(FeatureValidationError):

                    validate_feature(
                        replace(feature, values=values)
                    )

    def test_invalid_schema(self):

        feature = self.extractor.extract(**self.sample)

        with self.assertRaises(FeatureValidationError):

            validate_feature(
                replace(feature, schema_version=999)
            )


class ExtendedFeatureTests(unittest.TestCase):

    def setUp(self):

        FeatureExtractionTests.setUp(self)

        self.extended_config = FeatureConfig(
            profile=FeatureProfile.EXTENDED
        )

        self.extended = FeatureExtractor(
            self.extended_config
        )

        self.topology = {
            "endpoint_count": 12,
            "connection_count": 9,
            "mapped_packets": 240,
            "mapped_bytes": 192000
        }

    def test_extended_calculation(self):

        feature = self.extended.extract(
            **self.sample,
            topology=self.topology
        )

        self.assertEqual(
            feature.values,
            (
                100.0, 80000.0, 800.0,
                12.0, 9.0, 4.0, 3.0,
                0.8, 0.8
            )
        )

    def test_missing_topology(self):

        with self.assertRaises(FeatureValidationError):

            self.extended.extract(**self.sample)

    def test_invalid_topology(self):

        for changes in (
            {"mapped_packets": 301},
            {"mapped_bytes": 240001},
            {"endpoint_count": -1},
            {"connection_count": True},
            {"mapped_packets": 0},
            {"connection_count": 241},
            {"endpoint_count": 481}
        ):

            with self.subTest(changes=changes):

                with self.assertRaises(FeatureValidationError):

                    self.extended.extract(
                        **self.sample,
                        topology=self.topology | changes
                    )

    def test_profile_mismatch(self):

        feature = self.extended.extract(
            **self.sample,
            topology=self.topology
        )

        with self.assertRaises(FeatureValidationError):

            validate_feature(feature)


if __name__ == "__main__":

    unittest.main(verbosity=2)
