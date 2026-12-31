"""Database schema migration management for NetSentry AI."""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from database.connection_manager import create_connection


PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATABASE_PATH = PROJECT_ROOT / "database" / "netsentry.db"


from database.schema import MONITORING_SCHEMA
from database.live_alert_schema import LIVE_ALERT_SCHEMA
from database.topology_schema import TOPOLOGY_SCHEMA
from database.ids_schema import IDS_SCHEMA


MIGRATIONS = {
    1: (
        "Initialize migration tracking",
        ()
    ),

    2: (
        "Continuous monitoring infrastructure",
        MONITORING_SCHEMA
    ),
    3: (
        "Persistent live security alerts",
        LIVE_ALERT_SCHEMA
    ),
    4: (
        "Persistent network topology",
        TOPOLOGY_SCHEMA
    ),

    5: (
        "Persistent IDS intelligence",
        IDS_SCHEMA
    )
}


def run_migrations(database_path=DATABASE_PATH):
    """Apply pending database migrations."""

    database_path = Path(database_path)

    connection = create_connection(database_path)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                description TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
        """)

        applied_versions = {
            row[0]
            for row in connection.execute(
                "SELECT version FROM schema_migrations"
            )
        }

        unknown_versions = applied_versions - MIGRATIONS.keys()

        if unknown_versions:
            raise RuntimeError(
                f"Unsupported database versions: {unknown_versions}"
            )

        expected_versions = set(
            range(1, max(applied_versions, default=0) + 1)
        )

        if applied_versions != expected_versions:
            raise RuntimeError(
                "Database migration history contains gaps."
            )

        newly_applied = []

        for version, migration in sorted(MIGRATIONS.items()):

            if version in applied_versions:
                continue

            description, statements = migration

            for statement in statements:
                connection.execute(statement)

            connection.execute(
                """
                INSERT INTO schema_migrations
                    (version, description, applied_at)
                VALUES (?, ?, ?)
                """,
                (
                    version,
                    description,
                    datetime.now(timezone.utc).isoformat()
                )
            )

            newly_applied.append(version)

        connection.commit()

        return newly_applied

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_schema_version(database_path=DATABASE_PATH):
    """Return the current database schema version."""

    connection = create_connection(database_path)

    try:
        table_exists = connection.execute("""
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
            AND name = 'schema_migrations'
        """).fetchone()

        if not table_exists:
            return 0

        result = connection.execute("""
            SELECT COALESCE(MAX(version), 0)
            FROM schema_migrations
        """).fetchone()

        return result[0]

    finally:
        connection.close()


if __name__ == "__main__":

    print("=" * 50)
    print("NetSentry AI - Database Migration Engine")
    print("=" * 50)

    print("Previous schema version:", get_schema_version())

    applied = run_migrations()

    print("Applied migrations:", applied)
    print("Current schema version:", get_schema_version())

    print("=" * 50)
