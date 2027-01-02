"""Bounded historical data access for network machine learning."""

from contextlib import closing

from database.db_manager import get_connection

from ml_engine.feature_config import (
    FeatureConfig,
    FeatureProfile
)


class FeatureRepositoryError(RuntimeError):
    """Raised when historical feature retrieval fails."""


def get_historical_measurements(config=None):

    config = FeatureConfig() if config is None else config

    if not isinstance(config, FeatureConfig):

        raise ValueError("Invalid feature configuration.")

    columns = """
        m.metric_id,
        m.run_id,
        m.window_start,
        m.window_end,
        m.duration_seconds,
        m.packet_count,
        m.byte_count
    """

    join = ""

    if config.profile == FeatureProfile.EXTENDED:

        columns += """,
            t.endpoint_count,
            t.connection_count,
            t.mapped_packets,
            t.mapped_bytes
        """

        join = """
            JOIN topology_windows AS t
                ON t.metric_id = m.metric_id
        """

    query = f"""
        SELECT {columns}
        FROM traffic_metrics AS m
        JOIN monitoring_runs AS r
            ON r.run_id = m.run_id
        {join}
        WHERE r.status = ?
          AND m.duration_seconds >= ?
        ORDER BY m.run_id, m.window_start, m.metric_id
        LIMIT ?
    """

    with closing(get_connection()) as connection:

        connection.execute("PRAGMA query_only = ON")

        import sqlite3

        connection.row_factory = sqlite3.Row

        rows = connection.execute(
            query,
            (
                "stopped",
                config.minimum_window_seconds,
                config.maximum_dataset_rows + 1
            )
        ).fetchall()

        if len(rows) > config.maximum_dataset_rows:

            raise FeatureRepositoryError(
                "Historical dataset exceeds configured row limit."
            )

        return [dict(row) for row in rows]
