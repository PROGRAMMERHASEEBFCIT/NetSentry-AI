"""Regression tests for IDS schema version 5."""

import sqlite3
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
from unittest.mock import patch

from database.connection_manager import create_connection

from database.migration_manager import (
    MIGRATIONS,
    run_migrations,
    get_schema_version
)


class IDSMigrationTests(unittest.TestCase):

    def setUp(self):

        directory = TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        self.path = Path(directory.name) / "test.db"

    def test_fresh_migration(self):

        self.assertEqual(
            run_migrations(self.path),
            [1, 2, 3, 4, 5]
        )

    def test_schema_version(self):

        run_migrations(self.path)

        self.assertEqual(
            get_schema_version(self.path),
            5
        )

    def test_idempotency(self):

        run_migrations(self.path)

        self.assertEqual(
            run_migrations(self.path),
            []
        )

    def test_upgrade_from_version_four(self):

        old_migrations = {
            version: migration
            for version, migration in MIGRATIONS.items()
            if version <= 4
        }

        with patch(
            "database.migration_manager.MIGRATIONS",
            old_migrations
        ):

            self.assertEqual(
                run_migrations(self.path),
                [1, 2, 3, 4]
            )

        self.assertEqual(
            run_migrations(self.path),
            [5]
        )

    def test_ids_tables_exist(self):

        run_migrations(self.path)

        with closing(create_connection(self.path)) as conn:

            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type = 'table'"
                )
            }

            self.assertIn("ids_executions", tables)

            self.assertIn("ids_alerts", tables)

    def test_ids_indexes_exist(self):

        run_migrations(self.path)

        with closing(create_connection(self.path)) as conn:

            count = conn.execute(
                "SELECT COUNT(*) FROM sqlite_master "
                "WHERE type = 'index' "
                "AND name LIKE 'idx_ids_%'"
            ).fetchone()[0]

            self.assertEqual(count, 7)

    def test_strict_tables(self):

        run_migrations(self.path)

        with closing(create_connection(self.path)) as conn:

            tables = {
                row[1]: row[5]
                for row in conn.execute("PRAGMA table_list")
            }

            self.assertEqual(tables["ids_executions"], 1)

            self.assertEqual(tables["ids_alerts"], 1)

    def test_database_integrity(self):

        run_migrations(self.path)

        with closing(create_connection(self.path)) as conn:

            self.assertEqual(
                conn.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0],
                "ok"
            )

    def test_foreign_key_integrity(self):

        run_migrations(self.path)

        with closing(create_connection(self.path)) as conn:

            self.assertEqual(
                conn.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall(),
                []
            )

    def test_failed_migration_rolls_back(self):

        broken_migrations = dict(MIGRATIONS)

        broken_migrations[6] = (
            "Simulated migration failure",
            (
                "CREATE TABLE temporary_test (id INTEGER)",
                "INVALID SQL STATEMENT"
            )
        )

        run_migrations(self.path)

        with patch(
            "database.migration_manager.MIGRATIONS",
            broken_migrations
        ):

            with self.assertRaises(sqlite3.Error):

                run_migrations(self.path)

        self.assertEqual(
            get_schema_version(self.path),
            5
        )

        with closing(create_connection(self.path)) as conn:

            result = conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE name = 'temporary_test'"
            ).fetchone()

            self.assertIsNone(result)


if __name__ == "__main__":

    unittest.main(verbosity=2)
