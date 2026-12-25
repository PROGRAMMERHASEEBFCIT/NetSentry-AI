"""Centralized SQLite connection configuration."""

import sqlite3

from pathlib import Path


BUSY_TIMEOUT_MS = 5000


def create_connection(database_path):
    """Create a consistently configured SQLite connection."""

    connection = sqlite3.connect(
        Path(database_path),
        timeout=BUSY_TIMEOUT_MS / 1000
    )

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        connection.execute(
            f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}"
        )

        connection.execute("PRAGMA synchronous = FULL")

        return connection

    except Exception:
        connection.close()
        raise


def configure_database(database_path):
    """Enable persistent database reliability settings."""

    connection = create_connection(database_path)

    try:
        journal_mode = connection.execute(
            "PRAGMA journal_mode = WAL"
        ).fetchone()[0]

        if journal_mode.lower() != "wal":
            raise RuntimeError(
                f"Unable to enable WAL: {journal_mode}"
            )

        return {
            "journal_mode": journal_mode,
            "busy_timeout": BUSY_TIMEOUT_MS,
            "foreign_keys": True
        }

    finally:
        connection.close()
