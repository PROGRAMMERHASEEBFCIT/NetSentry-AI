"""Automated database reliability tests."""

import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import timedelta
from unittest.mock import patch

from core.time_utils import (
    normalize_timestamp,
    format_timestamp
)

from database.connection_manager import (
    create_connection,
    configure_database
)

from database.migration_manager import run_migrations

from database import monitoring_repository as repository


class DatabaseReliabilityTests(unittest.TestCase):

    def setUp(self):

        self.directory = TemporaryDirectory()

        self.addCleanup(self.directory.cleanup)

        self.path = (
            Path(self.directory.name) / "test.db"
        )

        configure_database(self.path)

        run_migrations(self.path)

    def connect(self):

        return create_connection(self.path)

    def test_wal_configuration(self):

        connection = self.connect()

        try:

            self.assertEqual(
                connection.execute(
                    "PRAGMA journal_mode"
                ).fetchone()[0],
                "wal"
            )

        finally:
            connection.close()

    def test_connection_settings(self):

        connection = self.connect()

        try:

            for setting, expected in [
                ("busy_timeout", 5000),
                ("foreign_keys", 1),
                ("synchronous", 2)
            ]:

                self.assertEqual(
                    connection.execute(
                        f"PRAGMA {setting}"
                    ).fetchone()[0],
                    expected
                )

        finally:
            connection.close()

    def test_reader_writer_concurrency(self):

        writer = self.connect()
        reader = self.connect()

        try:

            writer.execute(
                "CREATE TABLE test_data (value INTEGER)"
            )

            writer.execute(
                "INSERT INTO test_data VALUES (100)"
            )

            writer.commit()

            writer.execute("BEGIN IMMEDIATE")

            writer.execute(
                "UPDATE test_data SET value = 200"
            )

            self.assertEqual(
                reader.execute(
                    "SELECT value FROM test_data"
                ).fetchone()[0],
                100
            )

            writer.commit()

            self.assertEqual(
                reader.execute(
                    "SELECT value FROM test_data"
                ).fetchone()[0],
                200
            )

        finally:

            reader.close()
            writer.close()

    def test_migration_gap_rejection(self):

        connection = self.connect()

        try:

            connection.execute(
                "DELETE FROM schema_migrations "
                "WHERE version = 1"
            )

            connection.commit()

        finally:
            connection.close()

        with self.assertRaisesRegex(
            RuntimeError,
            "gaps"
        ):

            run_migrations(self.path)

    def test_timestamp_normalization(self):

        value = normalize_timestamp(
            "2026-12-25T19:30:00+05:00"
        )

        self.assertEqual(
            format_timestamp(value),
            "2026-12-25T14:30:00.000000+00:00"
        )

    def test_naive_timestamp_rejection(self):

        with self.assertRaises(ValueError):

            normalize_timestamp(
                "2026-12-25T14:30:00"
            )

    def test_timestamp_ordering(self):

        first = normalize_timestamp(
            "2026-12-25T14:30:00+00:00"
        )

        second = first + timedelta(microseconds=1)

        self.assertLess(
            format_timestamp(first),
            format_timestamp(second)
        )

    def test_monitoring_finalization(self):

        with patch.object(
            repository,
            "get_connection",
            side_effect=self.connect
        ):

            run_id = repository.start_run(
                "test-interface"
            )

            run = repository.get_run(run_id)

            start = normalize_timestamp(
                run["started_at"]
            )

            end = start + timedelta(seconds=10)

            repository.record_metric(
                run_id,
                format_timestamp(start),
                format_timestamp(end),
                100,
                5000
            )

            with patch.object(
                repository,
                "utc_now",
                return_value=format_timestamp(start)
            ):

                repository.finish_run(run_id)

            finished = repository.get_run(run_id)

            self.assertEqual(
                finished["status"],
                "stopped"
            )

            self.assertGreaterEqual(
                normalize_timestamp(
                    finished["ended_at"]
                ),
                end
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
