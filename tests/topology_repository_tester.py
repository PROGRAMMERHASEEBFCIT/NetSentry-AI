"""Regression tests for persistent network topology."""

import sqlite3
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import timedelta
from contextlib import closing
from unittest.mock import patch

from database.connection_manager import create_connection
from database.migration_manager import run_migrations

from database.monitoring_repository import (
    start_run,
    get_run,
    record_metric,
    finish_run
)

from database.topology_repository import (
    record_topology,
    get_endpoint,
    get_endpoints,
    get_connections,
    get_topology_summary
)

from core.time_utils import normalize_timestamp
from core.resource_errors import ResourceLimitExceeded

from monitoring.traffic_metrics import TrafficMetrics

from topology.endpoint import NetworkEndpoint
from topology.connection import NetworkConnection
from topology.topology_snapshot import TopologySnapshot
from topology.topology_limits import TopologyLimits


class TopologyRepositoryTests(unittest.TestCase):

    def setUp(self):

        directory = TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        self.path = Path(directory.name) / "test.db"

        run_migrations(self.path)

        def connect():

            return create_connection(self.path)

        for target in (
            "database.monitoring_repository.get_connection",
            "database.topology_repository.get_connection"
        ):

            patcher = patch(
                target,
                side_effect=connect
            )

            patcher.start()

            self.addCleanup(patcher.stop)

        self.run_id = start_run("test-interface")

        self.start = normalize_timestamp(
            get_run(self.run_id)["started_at"]
        )

        self.source = "192.0.2.1"

        self.destination = "198.51.100.1"

    def make_snapshot(
        self,
        packets=10,
        byte_count=1000,
        source=None,
        destination=None
    ):

        source = source or self.source

        destination = destination or self.destination

        return TopologySnapshot(
            metrics=TrafficMetrics(
                packets,
                byte_count,
                5
            ),
            endpoints=(
                NetworkEndpoint(
                    address=source,
                    sent_packets=packets,
                    sent_bytes=byte_count
                ),
                NetworkEndpoint(
                    address=destination,
                    received_packets=packets,
                    received_bytes=byte_count
                )
            ),
            connections=(
                NetworkConnection(
                    source=source,
                    destination=destination,
                    packet_count=packets,
                    byte_count=byte_count,
                    tcp_packets=packets
                ),
            )
        )

    def make_metric(
        self,
        offset=0,
        packets=10,
        byte_count=1000,
        run_id=None
    ):

        run_id = (
            self.run_id
            if run_id is None
            else run_id
        )

        origin = normalize_timestamp(
            get_run(run_id)["started_at"]
        )

        start = origin + timedelta(seconds=offset)

        end = start + timedelta(seconds=5)

        return record_metric(
            run_id,
            start.isoformat(timespec="microseconds"),
            end.isoformat(timespec="microseconds"),
            packets,
            byte_count
        )

    def store_first(self):

        metric_id = self.make_metric()

        record_topology(
            self.run_id,
            metric_id,
            self.make_snapshot()
        )

        return metric_id

    def test_initial_persistence(self):

        self.store_first()

        summary = get_topology_summary(self.run_id)

        self.assertEqual(summary["endpoint_count"], 2)

        self.assertEqual(summary["connection_count"], 1)

        self.assertEqual(summary["mapped_packets"], 10)

    def test_cumulative_aggregation(self):

        self.store_first()

        metric = self.make_metric(
            offset=5,
            packets=20,
            byte_count=2000
        )

        result = record_topology(
            self.run_id,
            metric,
            self.make_snapshot(20, 2000)
        )

        self.assertEqual(result["new_endpoints"], 0)

        self.assertEqual(result["new_connections"], 0)

        edge = get_connections(self.run_id)[0]

        self.assertEqual(edge["packet_count"], 30)

        self.assertEqual(edge["byte_count"], 3000)

        self.assertEqual(edge["tcp_packets"], 30)

    def test_duplicate_window_rejected(self):

        metric = self.store_first()

        before = get_topology_summary(self.run_id)

        with self.assertRaises(ValueError):

            record_topology(
                self.run_id,
                metric,
                self.make_snapshot()
            )

        self.assertEqual(
            get_topology_summary(self.run_id),
            before
        )

    def test_packet_mismatch_rejected(self):

        metric = self.make_metric()

        with self.assertRaises(ValueError):

            record_topology(
                self.run_id,
                metric,
                self.make_snapshot(20, 1000)
            )

        self.assertEqual(
            get_endpoints(self.run_id),
            []
        )

    def test_byte_mismatch_rejected(self):

        metric = self.make_metric()

        with self.assertRaises(ValueError):

            record_topology(
                self.run_id,
                metric,
                self.make_snapshot(10, 2000)
            )

    def test_duration_mismatch_rejected(self):

        metric = self.make_metric()

        original = self.make_snapshot()

        snapshot = TopologySnapshot(
            metrics=TrafficMetrics(10, 1000, 6),
            endpoints=original.endpoints,
            connections=original.connections
        )

        with self.assertRaises(ValueError):

            record_topology(
                self.run_id,
                metric,
                snapshot
            )

    def test_missing_measurement_rejected(self):

        with self.assertRaises(ValueError):

            record_topology(
                self.run_id,
                999999,
                self.make_snapshot()
            )

    def test_cross_run_measurement_rejected(self):

        metric = self.make_metric()

        another_run = start_run("another-interface")

        with self.assertRaises(ValueError):

            record_topology(
                another_run,
                metric,
                self.make_snapshot()
            )

    def test_inactive_run_rejected(self):

        metric = self.make_metric()

        finish_run(self.run_id)

        with self.assertRaises(RuntimeError):

            record_topology(
                self.run_id,
                metric,
                self.make_snapshot()
            )

    def test_invalid_snapshot_rejected(self):

        metric = self.make_metric()

        with self.assertRaises(TypeError):

            record_topology(
                self.run_id,
                metric,
                None
            )

    def test_invalid_run_id_rejected(self):

        with self.assertRaises(ValueError):

            get_topology_summary(True)

    def test_endpoint_resource_limit(self):

        metric = self.make_metric()

        limits = TopologyLimits(
            max_endpoints=1
        )

        with self.assertRaises(ResourceLimitExceeded):

            record_topology(
                self.run_id,
                metric,
                self.make_snapshot(),
                limits=limits
            )

        self.assertEqual(
            get_endpoints(self.run_id),
            []
        )

    def test_query_resource_limits(self):

        with self.assertRaises(ResourceLimitExceeded):

            get_endpoints(
                self.run_id,
                limit=1001
            )

        with self.assertRaises(ResourceLimitExceeded):

            get_connections(
                self.run_id,
                limit=2001
            )

    def test_run_isolation(self):

        self.store_first()

        another_run = start_run("another-interface")

        metric = self.make_metric(
            run_id=another_run
        )

        record_topology(
            another_run,
            metric,
            self.make_snapshot()
        )

        first = get_endpoint(
            self.run_id,
            self.source
        )

        second = get_endpoint(
            another_run,
            self.source
        )

        self.assertNotEqual(
            first["endpoint_id"],
            second["endpoint_id"]
        )

        self.assertEqual(first["sent_packets"], 10)

        self.assertEqual(second["sent_packets"], 10)

    def test_ipv6_persistence(self):

        metric = self.make_metric()

        snapshot = self.make_snapshot(
            source="2001:db8::1",
            destination="2001:db8::2"
        )

        record_topology(
            self.run_id,
            metric,
            snapshot
        )

        endpoint = get_endpoint(
            self.run_id,
            "2001:0db8:0:0:0:0:0:1"
        )

        self.assertEqual(endpoint["ip_version"], 6)

        self.assertEqual(
            endpoint["address"],
            "2001:db8::1"
        )

    def test_missing_endpoint_lookup(self):

        self.assertIsNone(
            get_endpoint(
                self.run_id,
                self.source
            )
        )

    def test_empty_topology_window(self):

        metric = self.make_metric(
            packets=0,
            byte_count=0
        )

        snapshot = TopologySnapshot(
            metrics=TrafficMetrics(0, 0, 5)
        )

        record_topology(
            self.run_id,
            metric,
            snapshot
        )

        summary = get_topology_summary(self.run_id)

        self.assertEqual(
            summary["processed_windows"],
            1
        )

        self.assertEqual(
            summary["endpoint_count"],
            0
        )

    def test_unmapped_traffic(self):

        metric = self.make_metric()

        snapshot = TopologySnapshot(
            metrics=TrafficMetrics(10, 1000, 5)
        )

        record_topology(
            self.run_id,
            metric,
            snapshot
        )

        summary = get_topology_summary(self.run_id)

        self.assertEqual(
            summary["unmapped_packets"],
            10
        )

        self.assertEqual(
            summary["packet_coverage_percent"],
            0
        )

    def test_transaction_rollback(self):

        self.store_first()

        metric = self.make_metric(offset=5)

        before = get_topology_summary(self.run_id)

        endpoints_before = get_endpoints(self.run_id)

        connections_before = get_connections(self.run_id)

        with closing(create_connection(self.path)) as connection:

            connection.execute("""
                CREATE TRIGGER reject_topology_window
                BEFORE INSERT ON topology_windows
                BEGIN
                    SELECT RAISE(
                        ABORT,
                        'Simulated persistence failure'
                    );
                END
            """)

            connection.commit()

        with self.assertRaises(sqlite3.IntegrityError):

            record_topology(
                self.run_id,
                metric,
                self.make_snapshot()
            )

        self.assertEqual(
            get_topology_summary(self.run_id),
            before
        )

        self.assertEqual(
            get_endpoints(self.run_id),
            endpoints_before
        )

        self.assertEqual(
            get_connections(self.run_id),
            connections_before
        )

        with closing(create_connection(self.path)) as connection:

            connection.execute(
                "DROP TRIGGER reject_topology_window"
            )

            connection.commit()

        record_topology(
            self.run_id,
            metric,
            self.make_snapshot()
        )

        self.assertEqual(
            get_topology_summary(
                self.run_id
            )["mapped_packets"],
            20
        )

    def test_historical_retrieval(self):

        self.store_first()

        before = get_topology_summary(self.run_id)

        finish_run(self.run_id)

        self.assertEqual(
            get_topology_summary(self.run_id),
            before
        )

    def test_database_integrity(self):

        self.store_first()

        with closing(create_connection(self.path)) as connection:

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


if __name__ == "__main__":

    unittest.main(verbosity=2)
