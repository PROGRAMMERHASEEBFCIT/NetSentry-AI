"""Integration tests for transactional graph retrieval."""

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
    finish_run,
    get_completed_runs
)

from database.topology_repository import (
    record_topology,
    get_graph_snapshot,
    get_topology_summary
)

from core.time_utils import normalize_timestamp

from monitoring.traffic_metrics import TrafficMetrics

from topology.topology_collector import TopologyCollector
from topology.topology_limits import TopologyLimits
from topology.graph_builder import TopologyGraphBuilder


class GraphSnapshotFixture:

    def setUp(self):

        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.path = Path(directory.name) / "test.db"

        run_migrations(self.path)

        with closing(create_connection(self.path)) as connection:

            connection.execute("PRAGMA journal_mode=WAL")

        for target in (
            "database.monitoring_repository.get_connection",
            "database.topology_repository.get_connection"
        ):

            patcher = patch(
                target,
                side_effect=lambda: create_connection(self.path)
            )

            patcher.start()
            self.addCleanup(patcher.stop)

        self.run_id = start_run("test-interface")

        self.source = "192.0.2.1"
        self.destination = "192.0.2.2"

    def store_edge(
        self,
        source=None,
        destination=None,
        packets=10,
        byte_count=1000,
        offset=0,
        run_id=None
    ):

        source = source or self.source
        destination = destination or self.destination

        if run_id is None:
            run_id = self.run_id

        collector = TopologyCollector()

        for index in range(packets):

            length = byte_count // packets

            if index == packets - 1:
                length += byte_count % packets

            collector.observe(
                source,
                destination,
                "TCP",
                length
            )

        snapshot = collector.build_snapshot(
            TrafficMetrics(packets, byte_count, 5)
        )

        origin = normalize_timestamp(
            get_run(run_id)["started_at"]
        )

        start = origin + timedelta(seconds=offset)
        end = start + timedelta(seconds=5)

        metric_id = record_metric(
            run_id,
            start.isoformat(timespec="microseconds"),
            end.isoformat(timespec="microseconds"),
            packets,
            byte_count
        )

        record_topology(run_id, metric_id, snapshot)

    def finalize(self):

        finish_run(self.run_id, status="stopped")


class GraphSnapshotTests(
    GraphSnapshotFixture,
    unittest.TestCase
):

    def test_complete_snapshot(self):

        self.store_edge()
        self.finalize()

        snapshot = get_graph_snapshot(self.run_id)

        self.assertEqual(len(snapshot["endpoints"]), 2)
        self.assertEqual(len(snapshot["connections"]), 1)

    def test_summary_consistency(self):

        self.store_edge()
        self.finalize()

        snapshot = get_graph_snapshot(self.run_id)

        self.assertEqual(
            snapshot["summary"],
            get_topology_summary(self.run_id)
        )

    def test_packet_accounting(self):

        self.store_edge()
        self.finalize()

        graph = TopologyGraphBuilder().build(self.run_id)

        self.assertEqual(
            graph.graph["displayed_packets"], 10
        )

    def test_byte_accounting(self):

        self.store_edge()
        self.finalize()

        graph = TopologyGraphBuilder().build(self.run_id)

        self.assertEqual(
            graph.graph["displayed_bytes"], 1000
        )

    def test_active_session_rejected(self):

        with self.assertRaises(ValueError):
            get_graph_snapshot(self.run_id)

    def test_missing_session_rejected(self):

        with self.assertRaises(ValueError):
            get_graph_snapshot(999999)

    def test_invalid_session_ids(self):

        for value in (0, -1, True, None, "1"):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):
                    get_graph_snapshot(value)

    def test_empty_finalized_session(self):

        self.finalize()

        snapshot = get_graph_snapshot(self.run_id)

        self.assertEqual(snapshot["endpoints"], [])
        self.assertEqual(snapshot["connections"], [])

    def test_endpoint_limit(self):

        self.store_edge()
        self.finalize()

        snapshot = get_graph_snapshot(
            self.run_id,
            TopologyLimits(max_visual_endpoints=1)
        )

        self.assertEqual(len(snapshot["endpoints"]), 1)
        self.assertEqual(snapshot["connections"], [])

    def test_connection_limit(self):

        self.store_edge()

        self.store_edge(
            self.destination,
            self.source,
            offset=5
        )

        self.finalize()

        snapshot = get_graph_snapshot(
            self.run_id,
            TopologyLimits(max_visual_connections=1)
        )

        self.assertEqual(len(snapshot["connections"]), 1)

    def test_filter_before_limit(self):

        a = "192.0.2.1"
        b = "192.0.2.2"
        c = "192.0.2.3"
        d = "192.0.2.4"

        self.store_edge(a, c, byte_count=1000)

        self.store_edge(
            b, d,
            byte_count=1000,
            offset=5
        )

        self.store_edge(
            a, b,
            byte_count=100,
            offset=10
        )

        self.finalize()

        snapshot = get_graph_snapshot(
            self.run_id,
            TopologyLimits(
                max_visual_endpoints=2,
                max_visual_connections=1,
                max_connection_query=1
            )
        )

        self.assertEqual(
            {row["address"] for row in snapshot["endpoints"]},
            {a, b}
        )

        self.assertEqual(len(snapshot["connections"]), 1)

        edge = snapshot["connections"][0]

        self.assertEqual(
            (edge["source"], edge["destination"]),
            (a, b)
        )

    def test_session_isolation(self):

        self.store_edge()
        self.finalize()

        other = start_run("other-interface")

        self.store_edge(
            source="198.51.100.1",
            destination="198.51.100.2",
            run_id=other
        )

        finish_run(other, status="stopped")

        snapshot = get_graph_snapshot(self.run_id)

        self.assertEqual(
            {row["address"] for row in snapshot["endpoints"]},
            {self.source, self.destination}
        )

    def test_single_database_connection(self):

        self.store_edge()
        self.finalize()

        with patch(
            "database.topology_repository.get_connection",
            side_effect=lambda: create_connection(self.path)
        ) as connect:

            get_graph_snapshot(self.run_id)

            self.assertEqual(connect.call_count, 1)

    def test_concurrent_deletion_snapshot(self):

        from database import topology_repository

        self.store_edge()
        self.finalize()

        original = topology_repository._get_topology_summary

        def summary_then_delete(connection, run_id):

            summary = original(connection, run_id)

            with closing(create_connection(self.path)) as writer:

                writer.execute(
                    "DELETE FROM monitoring_runs WHERE run_id = ?",
                    (run_id,)
                )

                writer.commit()

            return summary

        with patch(
            "database.topology_repository._get_topology_summary",
            side_effect=summary_then_delete
        ):

            snapshot = get_graph_snapshot(self.run_id)

        self.assertEqual(len(snapshot["endpoints"]), 2)
        self.assertEqual(len(snapshot["connections"]), 1)

        self.assertIsNone(get_run(self.run_id))

    def test_active_runs_excluded_from_history(self):

        self.assertEqual(get_completed_runs(), [])

        self.finalize()

        self.assertEqual(
            get_completed_runs()[0]["run_id"],
            self.run_id
        )

    def test_history_order_and_limit(self):

        self.finalize()

        other = start_run("other-interface")

        finish_run(other, status="stopped")

        runs = get_completed_runs(limit=1)

        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["run_id"], other)

    def test_invalid_history_limits(self):

        for value in (0, -1, 501, True, "100"):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):
                    get_completed_runs(value)


if __name__ == "__main__":
    unittest.main(verbosity=2)
