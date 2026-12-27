"""Persistent storage for continuous security findings."""

import sqlite3

from contextlib import closing

from core.time_utils import (
    utc_now,
    normalize_timestamp,
    format_timestamp
)

from database.db_manager import get_connection

from database.monitoring_repository import transaction

from intelligence.security_alert import SecurityAlert


def validate_run_id(run_id):

    if type(run_id) is not int or run_id <= 0:

        raise ValueError("Invalid monitoring run ID.")


def record_alert(
    run_id,
    window_start,
    window_end,
    alert
):

    validate_run_id(run_id)

    if not isinstance(alert, SecurityAlert):

        raise TypeError("Invalid security alert.")

    start = normalize_timestamp(window_start)
    end = normalize_timestamp(window_end)

    if end <= start:

        raise ValueError("Invalid alert window.")

    start_text = format_timestamp(start)
    end_text = format_timestamp(end)

    with transaction() as connection:

        run = connection.execute("""
            SELECT status, started_at
            FROM monitoring_runs
            WHERE run_id = ?
        """, (run_id,)).fetchone()

        if run is None:

            raise ValueError(
                "Monitoring run not found."
            )

        if run[0] != "running":

            raise RuntimeError(
                "Monitoring run is not active."
            )

        if start < normalize_timestamp(run[1]):

            raise ValueError(
                "Alert precedes monitoring run."
            )

        measurement = connection.execute("""
            SELECT metric_id
            FROM traffic_metrics
            WHERE run_id = ?
              AND window_start = ?
              AND window_end = ?
        """, (
            run_id,
            start_text,
            end_text
        )).fetchone()

        if measurement is None:

            raise ValueError(
                "Matching traffic measurement not found."
            )

        cursor = connection.execute("""
            INSERT INTO live_security_alerts (

                run_id,
                window_start,
                window_end,
                rule_id,
                title,
                severity,
                description,
                observed_value,
                threshold,
                unit,
                source,
                destination,
                created_at

            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?
            )
        """, (

            run_id,
            start_text,
            end_text,
            alert.rule_id,
            alert.title,
            alert.severity.value,
            alert.description,
            alert.observed_value,
            alert.threshold,
            alert.unit,
            alert.source,
            alert.destination,
            utc_now()

        ))

        return cursor.lastrowid


def get_alert(alert_id):

    if type(alert_id) is not int or alert_id <= 0:

        raise ValueError("Invalid alert ID.")

    with closing(get_connection()) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute("""
            SELECT *
            FROM live_security_alerts
            WHERE alert_id = ?
        """, (alert_id,)).fetchone()

        return dict(row) if row else None


def get_recent_alerts(run_id, limit=100):

    validate_run_id(run_id)

    if type(limit) is not int or not 1 <= limit <= 10000:

        raise ValueError("Invalid alert retrieval limit.")

    with closing(get_connection()) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT *
            FROM live_security_alerts
            WHERE run_id = ?
            ORDER BY window_start DESC, alert_id DESC
            LIMIT ?
        """, (run_id, limit)).fetchall()

        return [dict(row) for row in rows]


def get_alert_statistics(run_id):

    validate_run_id(run_id)

    with closing(get_connection()) as connection:

        rows = connection.execute("""
            SELECT severity, COUNT(*)
            FROM live_security_alerts
            WHERE run_id = ?
            GROUP BY severity
        """, (run_id,)).fetchall()

        statistics = {
            "informational": 0,
            "low": 0,
            "medium": 0,
            "high": 0,
            "critical": 0
        }

        for severity, count in rows:

            statistics[severity] = count

        statistics["total"] = sum(
            statistics.values()
        )

        return statistics
