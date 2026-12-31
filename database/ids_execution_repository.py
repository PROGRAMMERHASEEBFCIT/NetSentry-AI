"""Persistence operations for completed IDS evidence imports."""

import sqlite3

from contextlib import closing
from dataclasses import asdict

from database.db_manager import get_connection

from ids.execution_validator import validate_execution


class DuplicateEvidenceError(RuntimeError):
    """Evidence has already been imported."""


class EvidenceIdentityConflictError(RuntimeError):
    """An evidence identifier refers to different content."""


def _validate_execution_id(execution_id):

    if (
        type(execution_id) is not int
        or not 1 <= execution_id <= 2**63 - 1
    ):

        raise ValueError("Invalid execution identifier.")


def _validate_limit(limit):

    if type(limit) is not int or not 1 <= limit <= 1000:

        raise ValueError(
            "Limit must be between 1 and 1000."
        )


def insert_execution(connection, execution):
    """Insert execution metadata inside a caller-owned transaction."""

    validate_execution(execution)

    if not connection.in_transaction:

        raise RuntimeError(
            "An active transaction is required."
        )

    existing_id = connection.execute(
        """
        SELECT evidence_hash
        FROM ids_executions
        WHERE evidence_id = ?
        """,
        (execution.evidence_id,)
    ).fetchone()

    if existing_id is not None:

        if existing_id[0] != execution.evidence_hash:

            raise EvidenceIdentityConflictError(
                "Evidence identifier already refers "
                "to different content."
            )

        raise DuplicateEvidenceError(
            "Evidence has already been imported."
        )

    existing_hash = connection.execute(
        """
        SELECT execution_id
        FROM ids_executions
        WHERE evidence_hash = ?
        """,
        (execution.evidence_hash,)
    ).fetchone()

    if existing_hash is not None:

        raise DuplicateEvidenceError(
            "Identical evidence has already been imported."
        )

    cursor = connection.execute(
        """
        INSERT INTO ids_executions (
            evidence_id,
            evidence_hash,
            engine,
            engine_version,
            started_at,
            completed_at,
            status,
            evidence_bytes,
            total_lines,
            total_events,
            malformed_events,
            blank_lines,
            candidate_alerts,
            normalized_alerts,
            rejected_alerts,
            duplicate_alerts,
            total_alerts
        )
        VALUES (
            :evidence_id,
            :evidence_hash,
            :engine,
            :engine_version,
            :started_at,
            :completed_at,
            'completed',
            :evidence_bytes,
            :total_lines,
            :total_events,
            :malformed_events,
            :blank_lines,
            :candidate_alerts,
            :normalized_alerts,
            :rejected_alerts,
            :duplicate_alerts,
            :total_alerts
        )
        """,
        asdict(execution)
    )

    return cursor.lastrowid


def get_execution(execution_id):
    """Retrieve one completed IDS execution."""

    _validate_execution_id(execution_id)

    with closing(get_connection()) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute(
            """
            SELECT *
            FROM ids_executions
            WHERE execution_id = ?
            """,
            (execution_id,)
        ).fetchone()

        return dict(row) if row is not None else None


def get_recent_executions(limit=100):
    """Retrieve recent completed IDS executions."""

    _validate_limit(limit)

    with closing(get_connection()) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            """
            SELECT *
            FROM ids_executions
            ORDER BY completed_at DESC,
                     execution_id DESC
            LIMIT ?
            """,
            (limit,)
        ).fetchall()

        return [dict(row) for row in rows]
