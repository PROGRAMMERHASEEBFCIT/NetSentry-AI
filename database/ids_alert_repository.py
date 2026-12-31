"""Persistent storage and retrieval of normalized IDS alerts."""

import sqlite3

from contextlib import closing
from datetime import datetime, timezone

from database.db_manager import get_connection

from ids.alert_model import AlertSeverity
from ids.alert_validators import normalize_ip
from ids.alert_deduplicator import AlertDeduplicator

from ids.persistent_alert_validator import (
    validate_persistent_alert
)


def _validate_id(value):

    if (
        type(value) is not int
        or not 1 <= value <= 2**63 - 1
    ):

        raise ValueError("Invalid identifier.")


def _validate_limit(limit):

    if (
        type(limit) is not int
        or not 1 <= limit <= 1000
    ):

        raise ValueError(
            "Limit must be between 1 and 1000."
        )


def insert_alert(connection, execution_id, alert):
    """Insert a validated alert in a caller-owned transaction."""

    _validate_id(execution_id)

    validate_persistent_alert(alert)

    if not connection.in_transaction:

        raise RuntimeError(
            "An active transaction is required."
        )

    execution = connection.execute(
        """
        SELECT evidence_id, total_lines
        FROM ids_executions
        WHERE execution_id = ?
        """,
        (execution_id,)
    ).fetchone()

    if execution is None:

        raise ValueError(
            "IDS execution does not exist."
        )

    if execution[0] != alert.evidence_id:

        raise ValueError(
            "Alert evidence identifier mismatch."
        )

    if alert.line_number > execution[1]:

        raise ValueError(
            "Alert line exceeds evidence boundaries."
        )

    values = alert.to_dict()

    values["execution_id"] = execution_id

    values["timestamp"] = alert.timestamp.astimezone(
        timezone.utc
    ).isoformat(timespec="microseconds")

    values["fingerprint"] = (
        AlertDeduplicator.fingerprint(alert).hex()
    )

    values["created_at"] = datetime.now(
        timezone.utc
    ).isoformat(timespec="microseconds")

    cursor = connection.execute(
        """
        INSERT INTO ids_alerts (
            execution_id,
            engine,
            signature_id,
            signature_revision,
            signature,
            category,
            severity,
            original_severity,
            timestamp,
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            protocol,
            application_protocol,
            flow_id,
            packet_number,
            action,
            evidence_id,
            line_number,
            fingerprint,
            created_at
        )
        VALUES (
            :execution_id,
            :engine,
            :signature_id,
            :signature_revision,
            :signature,
            :category,
            :severity,
            :original_severity,
            :timestamp,
            :source_ip,
            :destination_ip,
            :source_port,
            :destination_port,
            :protocol,
            :application_protocol,
            :flow_id,
            :packet_number,
            :action,
            :evidence_id,
            :line_number,
            :fingerprint,
            :created_at
        )
        """,
        values
    )

    return cursor.lastrowid


def get_alert(alert_id):
    """Retrieve an individual persistent IDS alert."""

    _validate_id(alert_id)

    with closing(get_connection()) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute(
            """
            SELECT *
            FROM ids_alerts
            WHERE alert_id = ?
            """,
            (alert_id,)
        ).fetchone()

        return dict(row) if row is not None else None


def get_recent_alerts(
    execution_id=None,
    severity=None,
    endpoint=None,
    limit=100
):
    """Retrieve alerts using optional investigation filters."""

    _validate_limit(limit)

    conditions = []

    parameters = []

    if execution_id is not None:

        _validate_id(execution_id)

        conditions.append("execution_id = ?")

        parameters.append(execution_id)

    if severity is not None:

        severity = AlertSeverity(severity).value

        conditions.append("severity = ?")

        parameters.append(severity)

    if endpoint is not None:

        endpoint = normalize_ip(endpoint)

        if endpoint is None:

            raise ValueError(
                "Endpoint cannot be empty."
            )

        conditions.append(
            "(source_ip = ? OR destination_ip = ?)"
        )

        parameters.extend(
            (endpoint, endpoint)
        )

    query = "SELECT * FROM ids_alerts"

    if conditions:

        query += " WHERE " + " AND ".join(conditions)

    query += """
        ORDER BY timestamp DESC,
                 alert_id DESC
        LIMIT ?
    """

    parameters.append(limit)

    with closing(get_connection()) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            query,
            parameters
        ).fetchall()

        return [dict(row) for row in rows]


def get_alert_statistics(execution_id=None):
    """Return severity counts for persistent IDS alerts."""

    statistics = {
        severity.value: 0
        for severity in AlertSeverity
    }

    query = """
        SELECT severity, COUNT(*)
        FROM ids_alerts
    """

    parameters = []

    if execution_id is not None:

        _validate_id(execution_id)

        query += " WHERE execution_id = ?"

        parameters.append(execution_id)

    query += " GROUP BY severity"

    with closing(get_connection()) as connection:

        rows = connection.execute(
            query,
            parameters
        ).fetchall()

        for severity, count in rows:

            statistics[severity] = count

    statistics["total"] = sum(
        statistics.values()
    )

    return statistics
