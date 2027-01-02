"""Isolated historical ML repository regression tests."""

import sqlite3
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from database.ml_feature_repository import (
    get_historical_measurements,
    FeatureRepositoryError
)

from ml_engine.feature_config import (
    FeatureConfig,
    FeatureProfile
)

from ml_engine.historical_loader import (
    HistoricalFeatureLoader
)


class HistoricalRepositoryTests(unittest.TestCase):

    def setUp(self):

        self.directory = tempfile.TemporaryDirectory()

        self.addCleanup(self.directory.cleanup)

        self.database_path = (
            Path(self.directory.name) / "test.db"
        )

        connection = sqlite3.connect(self.database_path)

        try:

            connection.executescript("""
                CREATE TABLE monitoring_runs (
                    run_id INTEGER PRIMARY KEY,
                    status TEXT NOT NULL
                );

                CREATE TABLE traffic_metrics (
                    metric_id INTEGER PRIMARY KEY,
                    run_id INTEGER NOT NULL,
                    window_start TEXT NOT NULL,
                    window_end TEXT NOT NULL,
                    duration_seconds REAL NOT NULL,
                    packet_count INTEGER NOT NULL,
                    byte_count INTEGER NOT NULL
                );

                CREATE TABLE topology_windows (
                    metric_id INTEGER PRIMARY KEY,
                    endpoint_count INTEGER NOT NULL,
                    connection_count INTEGER NOT NULL,
                    mapped_packets INTEGER NOT NULL,
                    mapped_bytes INTEGER NOT NULL
                );

                INSERT INTO monitoring_runs VALUES
                    (1, 'stopped'),
                    (2, 'stopped'),
                    (3, 'active'),
                    (4, 'failed');

                INSERT INTO traffic_metrics VALUES
                    (1, 1,
                     '2027-01-01T00:00:00+00:00',
                     '2027-01-01T00:00:03+00:00',
                     3.0, 300, 240000),

                    (2, 1,
                     '2027-01-01T00:00:03+00:00',
                     '2027-01-01T00:00:06+00:00',
                     3.0, 0, 0),

                    (3, 2,
                     '2027-01-01T00:00:00+00:00',
                     '2027-01-01T00:00:03+00:00',
                     3.0, 150, 90000),

                    (4, 2,
                     '2027-01-01T00:00:03+00:00',
                     '2027-01-01T00:00:03.5+00:00',
                     0.5, 20, 2000),

                    (5, 3,
                     '2027-01-01T00:00:00+00:00',
                     '2027-01-01T00:00:03+00:00',
                     3.0, 200, 100000),

                    (6, 4,
                     '2027-01-01T00:00:00+00:00',
                     '2027-01-01T00:00:03+00:00',
                     3.0, 100, 50000);

                INSERT INTO topology_windows VALUES
                    (1, 12, 9, 240, 192000);
            """)

            connection.commit()

        finally:

            connection.close()

        patcher = patch(
            "database.ml_feature_repository.get_connection",
            side_effect=self.create_connection
        )

        patcher.start()

        self.addCleanup(patcher.stop)

    def create_connection(self):

        return sqlite3.connect(self.database_path)

    def execute(self, query, parameters=()):

        connection = self.create_connection()

        try:

            connection.execute(query, parameters)

            connection.commit()

        finally:

            connection.close()

    def test_core_retrieval(self):

        rows = get_historical_measurements()

        self.assertEqual(len(rows), 3)

    def test_stopped_sessions_only(self):

        rows = get_historical_measurements()

        self.assertEqual(
            {row["run_id"] for row in rows},
            {1, 2}
        )

    def test_short_window_exclusion(self):

        rows = get_historical_measurements()

        self.assertNotIn(
            4,
            {row["metric_id"] for row in rows}
        )

    def test_configurable_duration(self):

        rows = get_historical_measurements(
            FeatureConfig(
                minimum_window_seconds=0.5
            )
        )

        self.assertEqual(len(rows), 4)

    def test_idle_window_retained(self):

        rows = get_historical_measurements()

        self.assertTrue(
            any(row["packet_count"] == 0 for row in rows)
        )

    def test_deterministic_ordering(self):

        rows = get_historical_measurements()

        self.assertEqual(
            [row["metric_id"] for row in rows],
            [1, 2, 3]
        )

    def test_extended_join(self):

        rows = get_historical_measurements(
            FeatureConfig(
                profile=FeatureProfile.EXTENDED
            )
        )

        self.assertEqual(len(rows), 1)

        self.assertEqual(rows[0]["endpoint_count"], 12)

    def test_dataset_limit(self):

        with self.assertRaises(FeatureRepositoryError):

            get_historical_measurements(
                FeatureConfig(maximum_dataset_rows=2)
            )

    def test_exact_dataset_limit(self):

        rows = get_historical_measurements(
            FeatureConfig(maximum_dataset_rows=3)
        )

        self.assertEqual(len(rows), 3)

    def test_invalid_configuration(self):

        with self.assertRaises(ValueError):

            get_historical_measurements("invalid")

    def test_loader_acceptance(self):

        result = HistoricalFeatureLoader().load()

        self.assertEqual(result.accepted_count, 3)

        self.assertEqual(result.rejected_count, 0)

        self.assertEqual(result.acceptance_rate, 100.0)

    def test_loader_session_count(self):

        result = HistoricalFeatureLoader().load()

        self.assertEqual(result.session_count, 2)

    def test_loader_feature_calculation(self):

        result = HistoricalFeatureLoader().load()

        self.assertEqual(
            result.features[0].values,
            (100.0, 80000.0, 800.0)
        )

    def test_loader_rejection_accounting(self):

        self.execute("""
            UPDATE traffic_metrics
            SET packet_count = -1
            WHERE metric_id = 1
        """)

        result = HistoricalFeatureLoader().load()

        self.assertEqual(result.total_measurements, 3)

        self.assertEqual(result.accepted_count, 2)

        self.assertEqual(result.rejected_count, 1)

        self.assertEqual(
            result.rejection_samples[0].metric_id,
            1
        )

    def test_loader_extended_profile(self):

        config = FeatureConfig(
            profile=FeatureProfile.EXTENDED
        )

        result = HistoricalFeatureLoader(config).load()

        self.assertEqual(result.accepted_count, 1)

        self.assertEqual(
            len(result.features[0].values),
            9
        )

    def test_empty_dataset(self):

        self.execute(
            "DELETE FROM traffic_metrics"
        )

        result = HistoricalFeatureLoader().load()

        self.assertEqual(result.accepted_count, 0)

        self.assertEqual(result.acceptance_rate, 0.0)

    def test_database_records_preserved(self):

        connection = self.create_connection()

        try:

            before = list(connection.iterdump())

            HistoricalFeatureLoader().load()

            after = list(connection.iterdump())

            self.assertEqual(before, after)

        finally:

            connection.close()

    def test_rejection_sample_limit(self):

        self.execute("""
            UPDATE traffic_metrics
            SET packet_count = -1
        """)

        loader = HistoricalFeatureLoader()

        loader.MAX_REJECTION_SAMPLES = 1

        result = loader.load()

        self.assertEqual(result.rejected_count, 3)

        self.assertEqual(
            len(result.rejection_samples),
            1
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
