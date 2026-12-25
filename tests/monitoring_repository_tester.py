"""Automated tests for the monitoring repository."""

import sqlite3
import tempfile
import unittest

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from database.migration_manager import run_migrations

from database.monitoring_repository import (
    start_run,
    record_metric,
    finish_run,
    get_run,
    get_recent_metrics
)


class MonitoringRepositoryTests(unittest.TestCase):

    def setUp(self):

        self.temp_directory = tempfile.TemporaryDirectory()

        self.addCleanup(self.temp_directory.cleanup)

        self.database_path = (
            Path(self.temp_directory.name) / "test.db"
        )

        run_migrations(self.database_path)

        def test_connection():

            connection = sqlite3.connect(
                self.database_path
            )

            connection.execute(
                "PRAGMA foreign_keys = ON"
            )

            return connection

        self.patcher = patch(
            "database.monitoring_repository.get_connection",
            side_effect=test_connection
        )

        self.patcher.start()

        self.addCleanup(self.patcher.stop)

        self.run_id = start_run("synthetic-test")

        self.start = datetime.now(timezone.utc)

        self.end = self.start + timedelta(seconds=1)

    def add_metric(self):

        return record_metric(
            self.run_id,
            self.start.isoformat(),
            self.end.isoformat(),
            100,
            50000
        )

    def test_run_creation(self):

        run = get_run(self.run_id)

        self.assertEqual(run["status"], "running")

        self.assertEqual(run["total_packets"], 0)

    def test_metric_creation(self):

        self.add_metric()

        metrics = get_recent_metrics(self.run_id)

        self.assertEqual(len(metrics), 1)

        self.assertEqual(metrics[0]["packet_count"], 100)

    def test_rate_calculation(self):

        self.add_metric()

        metric = get_recent_metrics(self.run_id)[0]

        self.assertAlmostEqual(
            metric["packets_per_second"], 100.0
        )

        self.assertAlmostEqual(
            metric["bits_per_second"], 400000.0
        )

    def test_run_totals(self):

        self.add_metric()

        run = get_run(self.run_id)

        self.assertEqual(run["total_packets"], 100)

        self.assertEqual(run["total_bytes"], 50000)

    def test_negative_values(self):

        with self.assertRaises(ValueError):

            record_metric(
                self.run_id,
                self.start.isoformat(),
                self.end.isoformat(),
                -10,
                500
            )

    def test_invalid_duration(self):

        with self.assertRaises(ValueError):

            record_metric(
                self.run_id,
                self.start.isoformat(),
                self.start.isoformat(),
                10,
                500
            )

    def test_duplicate_measurement(self):

        self.add_metric()

        with self.assertRaises(ValueError):

            self.add_metric()

        self.assertEqual(
            get_run(self.run_id)["total_packets"],
            100
        )

    def test_finish_run(self):

        finish_run(self.run_id, "stopped")

        run = get_run(self.run_id)

        self.assertEqual(run["status"], "stopped")

        self.assertIsNotNone(run["ended_at"])

    def test_finished_run_rejects_metrics(self):

        finish_run(self.run_id)

        with self.assertRaises(RuntimeError):

            self.add_metric()

    def test_invalid_final_status(self):

        with self.assertRaises(ValueError):

            finish_run(self.run_id, "invalid")

    def test_unknown_run(self):

        self.assertIsNone(get_run(999999))

    def test_unknown_packet_loss(self):

        finish_run(self.run_id)

        self.assertIsNone(
            get_run(self.run_id)["dropped_packets"]
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
