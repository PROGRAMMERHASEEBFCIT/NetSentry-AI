"""Integration tests for database initialization and upgrades."""

import sqlite3
from contextlib import closing
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from database.db_manager import initialize_database

from database.migration_manager import (
    get_schema_version,
    run_migrations
)


class MigrationIntegrationTests(unittest.TestCase):

    def setUp(self):

        self.directory = tempfile.TemporaryDirectory()

        self.addCleanup(self.directory.cleanup)

        self.path = (
            Path(self.directory.name) / "test.db"
        )

        self.patcher = patch(
            "database.db_manager.database_path",
            self.path
        )

        self.patcher.start()

        self.addCleanup(self.patcher.stop)

    def test_fresh_installation(self):

        initialize_database()

        self.assertEqual(
            get_schema_version(self.path),
            5
        )

        with closing(sqlite3.connect(self.path)) as connection, connection:

            tables = {
                row[0]
                for row in connection.execute("""
                    SELECT name
                    FROM sqlite_master
                    WHERE type = 'table'
                    AND name NOT LIKE 'sqlite_%'
                """)
            }

        expected = {
            "monitoring_sessions",
            "security_alerts",
            "protocol_statistics",
            "schema_migrations",
            "monitoring_runs",
            "traffic_metrics",
            "live_security_alerts",
            "topology_windows",
            "network_endpoints",
            "network_connections",
            "ids_executions",
            "ids_alerts"
        }

        self.assertEqual(tables, expected)

    def test_repeated_initialization(self):

        initialize_database()

        initialize_database()

        self.assertEqual(
            run_migrations(self.path),
            []
        )

        with closing(sqlite3.connect(self.path)) as connection, connection:

            count = connection.execute("""
                SELECT COUNT(*)
                FROM schema_migrations
            """).fetchone()[0]

        self.assertEqual(count, 5)

    def test_legacy_data_preservation(self):

        # Create the original database without migrations.
        with patch(
            "database.migration_manager.run_migrations"
        ):
            initialize_database()

        with closing(sqlite3.connect(self.path)) as connection, connection:

            cursor = connection.execute("""
                INSERT INTO monitoring_sessions (
                    timestamp,
                    capture_file,
                    total_packets,
                    total_bytes,
                    total_alerts,
                    security_status
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                "2026-01-01T12:00:00+00:00",
                "synthetic.pcapng",
                100,
                50000,
                0,
                "No thresholds exceeded"
            ))

            session_id = cursor.lastrowid

        initialize_database()

        self.assertEqual(
            get_schema_version(self.path),
            5
        )

        with closing(sqlite3.connect(self.path)) as connection, connection:

            row = connection.execute("""
                SELECT total_packets, total_bytes
                FROM monitoring_sessions
                WHERE session_id = ?
            """, (session_id,)).fetchone()

        self.assertEqual(row, (100, 50000))

    def test_version_two_to_three_preservation(self):

        from datetime import timedelta

        from database import migration_manager
        from database import monitoring_repository

        from core.time_utils import (
            normalize_timestamp,
            format_timestamp
        )

        legacy_migrations = {
            version: migration
            for version, migration
            in migration_manager.MIGRATIONS.items()
            if version <= 2
        }

        with patch.object(
            migration_manager,
            "MIGRATIONS",
            legacy_migrations
        ):

            initialize_database()

        self.assertEqual(
            get_schema_version(self.path),
            2
        )

        run_id = monitoring_repository.start_run(
            "test-interface"
        )

        run = monitoring_repository.get_run(run_id)

        start = normalize_timestamp(run["started_at"])

        end = start + timedelta(seconds=3)

        monitoring_repository.record_metric(
            run_id,
            format_timestamp(start),
            format_timestamp(end),
            100,
            22000
        )

        monitoring_repository.finish_run(run_id)

        original_run = monitoring_repository.get_run(
            run_id
        )

        original_metrics = (
            monitoring_repository.get_recent_metrics(
                run_id
            )
        )

        version_three_migrations = {
            version: migration
            for version, migration
            in migration_manager.MIGRATIONS.items()
            if version <= 3
        }

        with patch.object(
            migration_manager,
            "MIGRATIONS",
            version_three_migrations
        ):

            self.assertEqual(
                run_migrations(self.path),
                [3]
            )

        self.assertEqual(
            get_schema_version(self.path),
            3
        )

        self.assertEqual(
            monitoring_repository.get_run(run_id),
            original_run
        )

        self.assertEqual(
            monitoring_repository.get_recent_metrics(run_id),
            original_metrics
        )

        with patch.object(
            migration_manager,
            "MIGRATIONS",
            version_three_migrations
        ):

            self.assertEqual(
                run_migrations(self.path),
                []
            )

        with closing(sqlite3.connect(self.path)) as connection:

            self.assertEqual(
                connection.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0],
                "ok"
            )

            self.assertEqual(
                connection.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall(),
                []
            )

    def test_version_three_to_four_preservation(self):

        from datetime import timedelta

        from database import migration_manager
        from database import monitoring_repository

        from core.time_utils import (
            normalize_timestamp,
            format_timestamp
        )

        legacy_migrations = {
            version: migration
            for version, migration
            in migration_manager.MIGRATIONS.items()
            if version <= 3
        }

        with patch.object(
            migration_manager,
            "MIGRATIONS",
            legacy_migrations
        ):

            initialize_database()

        self.assertEqual(
            get_schema_version(self.path), 3
        )

        run_id = monitoring_repository.start_run(
            "migration-test"
        )

        run = monitoring_repository.get_run(run_id)

        start = normalize_timestamp(run["started_at"])

        monitoring_repository.record_metric(
            run_id,
            format_timestamp(start),
            format_timestamp(
                start + timedelta(seconds=5)
            ),
            100,
            22000
        )

        monitoring_repository.finish_run(run_id)

        tables = (
            "monitoring_sessions",
            "protocol_statistics",
            "security_alerts",
            "monitoring_runs",
            "traffic_metrics",
            "live_security_alerts"
        )

        def read_records():

            with closing(
                sqlite3.connect(self.path)
            ) as connection:

                return {
                    table: connection.execute(
                        f"SELECT * FROM {table} ORDER BY rowid"
                    ).fetchall()
                    for table in tables
                }

        original = read_records()

        version_four_migrations = {
            version: migration
            for version, migration
            in migration_manager.MIGRATIONS.items()
            if version <= 4
        }

        with patch.object(
            migration_manager,
            "MIGRATIONS",
            version_four_migrations
        ):

            self.assertEqual(
                run_migrations(self.path), [4]
            )

            self.assertEqual(
                get_schema_version(self.path), 4
            )

            self.assertEqual(
                read_records(), original
            )

            self.assertEqual(
                run_migrations(self.path), []
            )

        with closing(
            sqlite3.connect(self.path)
        ) as connection:

            for table in (
                "topology_windows",
                "network_endpoints",
                "network_connections"
            ):

                self.assertEqual(
                    connection.execute(
                        f"SELECT COUNT(*) FROM {table}"
                    ).fetchone()[0],
                    0
                )

            self.assertEqual(
                connection.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0],
                "ok"
            )

            self.assertEqual(
                connection.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall(),
                []
            )

    def test_database_integrity(self):

        initialize_database()

        with closing(sqlite3.connect(self.path)) as connection, connection:

            integrity = connection.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0]

            violations = connection.execute(
                "PRAGMA foreign_key_check"
            ).fetchall()

        self.assertEqual(integrity, "ok")

        self.assertEqual(violations, [])

    def test_unknown_schema_version(self):

        initialize_database()

        with closing(sqlite3.connect(self.path)) as connection, connection:

            connection.execute("""
                INSERT INTO schema_migrations
                VALUES (?, ?, ?)
            """, (
                999,
                "Unsupported future version",
                "2026-01-01T12:00:00+00:00"
            ))

        with self.assertRaises(RuntimeError):

            run_migrations(self.path)


if __name__ == "__main__":

    unittest.main(verbosity=2)
