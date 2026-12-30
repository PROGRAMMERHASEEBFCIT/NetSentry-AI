"""Database operations for continuous network monitoring."""

import math
import sqlite3

from contextlib import contextmanager
from core.time_utils import (
    utc_now,
    normalize_timestamp,
    format_timestamp
)

from database.db_manager import get_connection


FINAL_STATUSES = {
    "completed",
    "stopped",
    "failed",
    "interrupted"
}


def validate_count(value, name):
    """Validate a non-negative integer measurement."""

    if type(value) is not int or value < 0:
        raise ValueError(
            f"{name} must be a non-negative integer."
        )


@contextmanager
def transaction():
    """Manage a database transaction safely."""

    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        yield connection

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def start_run(interface):
    """Create a new continuous monitoring run."""

    if not isinstance(interface, str):
        raise ValueError("Interface must be a string.")

    interface = interface.strip()

    if not interface or interface.startswith("-"):
        raise ValueError("Invalid interface.")

    with transaction() as connection:

        cursor = connection.execute("""
            INSERT INTO monitoring_runs (
                interface,
                started_at,
                status
            )
            VALUES (?, ?, 'running')
        """, (interface, utc_now()))

        return cursor.lastrowid


def record_metric(
    run_id,
    window_start,
    window_end,
    packet_count,
    byte_count
):
    """Store a traffic measurement and update run totals."""

    validate_count(packet_count, "Packet count")
    validate_count(byte_count, "Byte count")

    start = normalize_timestamp(window_start)
    end = normalize_timestamp(window_end)

    duration = (end - start).total_seconds()

    if duration <= 0:
        raise ValueError(
            "Measurement duration must be positive."
        )

    packets_per_second = packet_count / duration

    bits_per_second = (byte_count * 8) / duration

    if not all(map(math.isfinite, (
        packets_per_second,
        bits_per_second
    ))):
        raise ValueError("Invalid traffic rate.")

    with transaction() as connection:

        run = connection.execute("""
            SELECT status, started_at
            FROM monitoring_runs
            WHERE run_id = ?
        """, (run_id,)).fetchone()

        if run is None:
            raise ValueError("Monitoring run not found.")

        if run[0] != "running":
            raise RuntimeError(
                "Monitoring run is not active."
            )

        if start < normalize_timestamp(run[1]):
            raise ValueError(
                "Measurement precedes monitoring run."
            )

        previous = connection.execute("""
            SELECT MAX(window_end)
            FROM traffic_metrics
            WHERE run_id = ?
        """, (run_id,)).fetchone()[0]

        if previous is not None:

            if start < normalize_timestamp(previous):
                raise ValueError(
                    "Measurement windows overlap."
                )

        cursor = connection.execute("""
            INSERT INTO traffic_metrics (
                run_id,
                window_start,
                window_end,
                duration_seconds,
                packet_count,
                byte_count,
                packets_per_second,
                bits_per_second
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            run_id,
            format_timestamp(start),
            format_timestamp(end),
            duration,
            packet_count,
            byte_count,
            packets_per_second,
            bits_per_second
        ))

        connection.execute("""
            UPDATE monitoring_runs
            SET total_packets = total_packets + ?,
                total_bytes = total_bytes + ?
            WHERE run_id = ?
        """, (
            packet_count,
            byte_count,
            run_id
        ))

        return cursor.lastrowid


def finish_run(
    run_id,
    status="stopped",
    dropped_packets=None,
    error_message=None
):
    """Finalize a monitoring run with consistent timestamps."""

    if status not in FINAL_STATUSES:
        raise ValueError("Invalid final status.")

    if dropped_packets is not None:
        validate_count(
            dropped_packets,
            "Dropped packets"
        )

    with transaction() as connection:

        run = connection.execute("""
            SELECT started_at, status
            FROM monitoring_runs
            WHERE run_id = ?
        """, (run_id,)).fetchone()

        if run is None or run[1] != "running":
            raise RuntimeError(
                "Active monitoring run not found."
            )

        ended_at = max(
            normalize_timestamp(utc_now()),
            normalize_timestamp(run[0])
        )

        latest_metric = connection.execute("""
            SELECT MAX(window_end)
            FROM traffic_metrics
            WHERE run_id = ?
        """, (run_id,)).fetchone()[0]

        if latest_metric is not None:
            ended_at = max(
                ended_at,
                normalize_timestamp(latest_metric)
            )

        cursor = connection.execute("""
            UPDATE monitoring_runs
            SET status = ?,
                ended_at = ?,
                dropped_packets = ?,
                error_message = ?
            WHERE run_id = ?
              AND status = 'running'
        """, (
            status,
            format_timestamp(ended_at),
            dropped_packets,
            error_message,
            run_id
        ))

        if cursor.rowcount != 1:
            raise RuntimeError(
                "Unable to finalize monitoring run."
            )


def get_run(run_id):
    """Retrieve a monitoring run."""

    connection = get_connection()

    try:

        connection.row_factory = sqlite3.Row

        row = connection.execute("""
            SELECT *
            FROM monitoring_runs
            WHERE run_id = ?
        """, (run_id,)).fetchone()

        return dict(row) if row else None

    finally:
        connection.close()


def get_recent_metrics(run_id, limit=60):
    """Retrieve recent measurements in chronological order."""

    if type(limit) is not int or not 1 <= limit <= 10000:
        raise ValueError(
            "Limit must be between 1 and 10000."
        )

    connection = get_connection()

    try:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT *
            FROM traffic_metrics
            WHERE run_id = ?
            ORDER BY window_start DESC
            LIMIT ?
        """, (run_id, limit)).fetchall()

        return [dict(row) for row in reversed(rows)]

    finally:
        connection.close()


def get_completed_runs(limit=100):
    """Retrieve recent finalized monitoring sessions."""

    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("Limit must be between 1 and 500.")

    connection = get_connection()

    try:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT
                run_id,
                interface,
                started_at,
                ended_at,
                status,
                total_packets,
                total_bytes
            FROM monitoring_runs
            WHERE status IN (
                'completed',
                'stopped',
                'failed',
                'interrupted'
            )
            ORDER BY run_id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()
