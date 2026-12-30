"""Transactional persistence for observed network topology."""

import math
import sqlite3

from contextlib import closing

from core.time_utils import utc_now

from database.db_manager import get_connection
from database.monitoring_repository import transaction

from topology.endpoint import normalize_endpoint
from topology.topology_snapshot import TopologySnapshot

from topology.topology_limits import (
    TopologyLimits,
    DEFAULT_TOPOLOGY_LIMITS
)


def validate_id(value, name):

    if type(value) is not int or value <= 0:

        raise ValueError(f"Invalid {name}.")


def resolve_limits(limits):

    if limits is None:

        return DEFAULT_TOPOLOGY_LIMITS

    if not isinstance(limits, TopologyLimits):

        raise TypeError("Invalid topology limits.")

    return limits


ENDPOINT_UPSERT = """
INSERT INTO network_endpoints (
    run_id,
    address,
    ip_version,
    address_scope,
    first_seen,
    last_seen,
    sent_packets,
    received_packets,
    sent_bytes,
    received_bytes
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

ON CONFLICT(run_id, address)
DO UPDATE SET

    first_seen = MIN(
        network_endpoints.first_seen,
        excluded.first_seen
    ),

    last_seen = MAX(
        network_endpoints.last_seen,
        excluded.last_seen
    ),

    sent_packets =
        network_endpoints.sent_packets
        + excluded.sent_packets,

    received_packets =
        network_endpoints.received_packets
        + excluded.received_packets,

    sent_bytes =
        network_endpoints.sent_bytes
        + excluded.sent_bytes,

    received_bytes =
        network_endpoints.received_bytes
        + excluded.received_bytes
"""


CONNECTION_UPSERT = """
INSERT INTO network_connections (
    run_id,
    source,
    destination,
    first_seen,
    last_seen,
    packet_count,
    byte_count,
    tcp_packets,
    udp_packets,
    icmp_packets,
    other_packets
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

ON CONFLICT(run_id, source, destination)
DO UPDATE SET

    first_seen = MIN(
        network_connections.first_seen,
        excluded.first_seen
    ),

    last_seen = MAX(
        network_connections.last_seen,
        excluded.last_seen
    ),

    packet_count =
        network_connections.packet_count
        + excluded.packet_count,

    byte_count =
        network_connections.byte_count
        + excluded.byte_count,

    tcp_packets =
        network_connections.tcp_packets
        + excluded.tcp_packets,

    udp_packets =
        network_connections.udp_packets
        + excluded.udp_packets,

    icmp_packets =
        network_connections.icmp_packets
        + excluded.icmp_packets,

    other_packets =
        network_connections.other_packets
        + excluded.other_packets
"""


SQLITE_MAX_INTEGER = 2**63 - 1


def validate_counter_addition(existing, incoming):

    if (
        type(existing) is not int
        or type(incoming) is not int
        or existing < 0
        or incoming < 0
    ):

        raise ValueError("Invalid persistent counter.")

    if incoming > SQLITE_MAX_INTEGER - existing:

        raise OverflowError(
            "Persistent topology counter exceeds "
            "SQLite integer capacity."
        )


def record_topology(
    run_id,
    metric_id,
    snapshot,
    limits=None
):

    validate_id(run_id, "monitoring run ID")

    validate_id(metric_id, "measurement ID")

    if not isinstance(snapshot, TopologySnapshot):

        raise TypeError("Invalid topology snapshot.")

    limits = resolve_limits(limits)

    limits.check_endpoints(snapshot.endpoint_count)

    limits.check_connections(snapshot.connection_count)

    with transaction() as connection:

        measurement = connection.execute("""
            SELECT
                m.window_start,
                m.window_end,
                m.packet_count,
                m.byte_count,
                m.duration_seconds,
                r.status

            FROM traffic_metrics AS m

            JOIN monitoring_runs AS r
                ON r.run_id = m.run_id

            WHERE m.metric_id = ?
              AND m.run_id = ?
        """, (metric_id, run_id)).fetchone()

        if measurement is None:

            raise ValueError(
                "Matching traffic measurement not found."
            )

        (
            start,
            end,
            packets,
            byte_count,
            duration,
            status
        ) = measurement

        if status != "running":

            raise RuntimeError(
                "Monitoring run is not active."
            )

        if (
            snapshot.metrics.packet_count != packets
            or snapshot.metrics.byte_count != byte_count
            or not math.isclose(
                snapshot.metrics.duration_seconds,
                duration,
                rel_tol=0.0,
                abs_tol=0.000001
            )
        ):

            raise ValueError(
                "Topology metrics do not match measurement."
            )

        existing_window = connection.execute("""
            SELECT metric_id
            FROM topology_windows
            WHERE metric_id = ?
        """, (metric_id,)).fetchone()

        if existing_window is not None:

            raise ValueError(
                "Topology window already recorded."
            )

        new_endpoints = 0

        new_connections = 0

        existing_endpoint_count = connection.execute(
            '''
            SELECT COUNT(*)
            FROM network_endpoints
            WHERE run_id = ?
            ''',
            (run_id,)
        ).fetchone()[0]

        existing_connection_count = connection.execute(
            '''
            SELECT COUNT(*)
            FROM network_connections
            WHERE run_id = ?
            ''',
            (run_id,)
        ).fetchone()[0]

        limits.check_persistent_endpoints(
            existing_endpoint_count
        )

        limits.check_persistent_connections(
            existing_connection_count
        )

        for endpoint in snapshot.endpoints:

            existing = connection.execute("""
                SELECT
                    sent_packets,
                    received_packets,
                    sent_bytes,
                    received_bytes
                FROM network_endpoints
                WHERE run_id = ?
                  AND address = ?
            """, (
                run_id,
                endpoint.address
            )).fetchone()

            incoming = (
                endpoint.sent_packets,
                endpoint.received_packets,
                endpoint.sent_bytes,
                endpoint.received_bytes
            )

            if existing is None:

                new_endpoints += 1

                limits.check_persistent_endpoints(
                    existing_endpoint_count
                    + new_endpoints
                )

                previous = (0, 0, 0, 0)

            else:

                previous = existing

            for old_count, new_count in zip(
                previous,
                incoming
            ):

                validate_counter_addition(
                    old_count,
                    new_count
                )

            connection.execute(
                ENDPOINT_UPSERT,
                (
                    run_id,
                    endpoint.address,
                    endpoint.ip_version,
                    endpoint.address_scope,
                    start,
                    end,
                    endpoint.sent_packets,
                    endpoint.received_packets,
                    endpoint.sent_bytes,
                    endpoint.received_bytes
                )
            )

        for edge in snapshot.connections:

            existing = connection.execute("""
                SELECT
                    packet_count,
                    byte_count,
                    tcp_packets,
                    udp_packets,
                    icmp_packets,
                    other_packets
                FROM network_connections
                WHERE run_id = ?
                  AND source = ?
                  AND destination = ?
            """, (
                run_id,
                edge.source,
                edge.destination
            )).fetchone()

            incoming = (
                edge.packet_count,
                edge.byte_count,
                edge.tcp_packets,
                edge.udp_packets,
                edge.icmp_packets,
                edge.other_packets
            )

            if existing is None:

                new_connections += 1

                limits.check_persistent_connections(
                    existing_connection_count
                    + new_connections
                )

                previous = (0, 0, 0, 0, 0, 0)

            else:

                previous = existing

            for old_count, new_count in zip(
                previous,
                incoming
            ):

                validate_counter_addition(
                    old_count,
                    new_count
                )

            connection.execute(
                CONNECTION_UPSERT,
                (
                    run_id,
                    edge.source,
                    edge.destination,
                    start,
                    end,
                    edge.packet_count,
                    edge.byte_count,
                    edge.tcp_packets,
                    edge.udp_packets,
                    edge.icmp_packets,
                    edge.other_packets
                )
            )

        connection.execute("""
            INSERT INTO topology_windows (
                metric_id,
                mapped_packets,
                mapped_bytes,
                endpoint_count,
                connection_count,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            metric_id,
            snapshot.mapped_packets,
            snapshot.mapped_bytes,
            snapshot.endpoint_count,
            snapshot.connection_count,
            utc_now()
        ))

        return {
            "run_id": run_id,
            "metric_id": metric_id,
            "new_endpoints": new_endpoints,
            "new_connections": new_connections,
            "observed_endpoints": snapshot.endpoint_count,
            "observed_connections": snapshot.connection_count,
            "mapped_packets": snapshot.mapped_packets,
            "mapped_bytes": snapshot.mapped_bytes
        }


def get_endpoint(run_id, address):

    validate_id(run_id, "monitoring run ID")

    address = normalize_endpoint(address)

    with closing(get_connection()) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute("""
            SELECT *
            FROM network_endpoints
            WHERE run_id = ?
              AND address = ?
        """, (run_id, address)).fetchone()

        return dict(row) if row else None


def get_endpoints(run_id, limit=100, limits=None):

    validate_id(run_id, "monitoring run ID")

    limits = resolve_limits(limits)

    limits.check_endpoint_query(limit)

    with closing(get_connection()) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT *
            FROM network_endpoints
            WHERE run_id = ?

            ORDER BY
                (sent_bytes + received_bytes) DESC,
                address ASC

            LIMIT ?
        """, (run_id, limit)).fetchall()

        return [dict(row) for row in rows]


def get_connections(run_id, limit=100, limits=None):

    validate_id(run_id, "monitoring run ID")

    limits = resolve_limits(limits)

    limits.check_connection_query(limit)

    with closing(get_connection()) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT *
            FROM network_connections
            WHERE run_id = ?

            ORDER BY
                byte_count DESC,
                source ASC,
                destination ASC

            LIMIT ?
        """, (run_id, limit)).fetchall()

        return [dict(row) for row in rows]


def get_topology_summary(run_id):

    validate_id(run_id, "monitoring run ID")

    with closing(get_connection()) as connection:

        return _get_topology_summary(connection, run_id)


def _get_topology_summary(connection, run_id):

    row = connection.execute("""
        SELECT
            (
                SELECT COUNT(*)
                FROM network_endpoints
                WHERE run_id = ?
            ),

            (
                SELECT COUNT(*)
                FROM network_connections
                WHERE run_id = ?
            ),

            COUNT(t.metric_id),

            COALESCE(SUM(t.mapped_packets), 0),

            COALESCE(SUM(t.mapped_bytes), 0),

            COALESCE(SUM(
                CASE WHEN t.metric_id IS NOT NULL
                THEN m.packet_count ELSE 0 END
            ), 0),

            COALESCE(SUM(
                CASE WHEN t.metric_id IS NOT NULL
                THEN m.byte_count ELSE 0 END
            ), 0),

            COUNT(m.metric_id),

            COALESCE(SUM(m.packet_count), 0),

            COALESCE(SUM(m.byte_count), 0)

        FROM traffic_metrics AS m

        LEFT JOIN topology_windows AS t
            ON t.metric_id = m.metric_id

        WHERE m.run_id = ?
    """, (run_id, run_id, run_id)).fetchone()

    (
        endpoints,
        connections,
        windows,
        mapped_packets,
        mapped_bytes,
        captured_packets,
        captured_bytes,
        total_windows,
        total_captured_packets,
        total_captured_bytes
    ) = row

    return {
        "run_id": run_id,
        "endpoint_count": endpoints,
        "connection_count": connections,
        "processed_windows": windows,
        "total_windows": total_windows,
        "missing_windows": total_windows - windows,
        "total_captured_packets": total_captured_packets,
        "total_captured_bytes": total_captured_bytes,
        "overall_unmapped_packets":
            total_captured_packets - mapped_packets,
        "overall_unmapped_bytes":
            total_captured_bytes - mapped_bytes,
        "window_coverage_percent": (
            windows / total_windows * 100
            if total_windows else 0.0
        ),
        "overall_packet_coverage_percent": (
            mapped_packets / total_captured_packets * 100
            if total_captured_packets else 0.0
        ),
        "mapped_packets": mapped_packets,
        "mapped_bytes": mapped_bytes,
        "captured_packets": captured_packets,
        "captured_bytes": captured_bytes,
        "unmapped_packets":
            captured_packets - mapped_packets,
        "unmapped_bytes":
            captured_bytes - mapped_bytes,
        "packet_coverage_percent": (
            mapped_packets / captured_packets * 100
            if captured_packets else 0.0
        )
    }


def get_graph_snapshot(run_id, limits=None):
    """Retrieve a bounded graph from one consistent read snapshot."""

    validate_id(run_id, "monitoring run ID")

    limits = resolve_limits(limits)

    endpoint_limit = limits.max_visual_endpoints
    connection_limit = limits.max_visual_connections

    limits.check_endpoint_query(endpoint_limit)
    limits.check_connection_query(connection_limit)

    with closing(get_connection()) as connection:

        connection.row_factory = sqlite3.Row

        connection.execute("BEGIN")

        try:

            run = connection.execute("""
                SELECT *
                FROM monitoring_runs
                WHERE run_id = ?
            """, (run_id,)).fetchone()

            if run is None:

                raise ValueError(
                    "Monitoring run does not exist."
                )

            if run["status"] == "running":

                raise ValueError(
                    "Select a completed monitoring run."
                )

            summary = _get_topology_summary(
                connection,
                run_id
            )

            endpoints = connection.execute("""
                SELECT *
                FROM network_endpoints
                WHERE run_id = ?

                ORDER BY
                    (sent_bytes + received_bytes) DESC,
                    address ASC

                LIMIT ?
            """, (
                run_id,
                endpoint_limit
            )).fetchall()

            connections = connection.execute("""
                WITH selected_endpoints AS (
                    SELECT address
                    FROM network_endpoints
                    WHERE run_id = ?

                    ORDER BY
                        (sent_bytes + received_bytes) DESC,
                        address ASC

                    LIMIT ?
                )

                SELECT c.*

                FROM network_connections AS c

                INNER JOIN selected_endpoints AS s
                    ON c.source = s.address

                INNER JOIN selected_endpoints AS d
                    ON c.destination = d.address

                WHERE c.run_id = ?

                ORDER BY
                    c.byte_count DESC,
                    c.source ASC,
                    c.destination ASC

                LIMIT ?
            """, (
                run_id,
                endpoint_limit,
                run_id,
                connection_limit
            )).fetchall()

            snapshot = {
                "run": dict(run),
                "summary": summary,
                "endpoints": [
                    dict(row) for row in endpoints
                ],
                "connections": [
                    dict(row) for row in connections
                ]
            }

            connection.commit()

            return snapshot

        except Exception:

            connection.rollback()

            raise
