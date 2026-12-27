"""Integration and resource protection tests for topology."""

import csv
import sqlite3
import unittest

from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import timedelta
from unittest.mock import patch
from contextlib import closing

from core.event_queue import BoundedEventQueue
from core.resource_errors import ResourceLimitExceeded
from core.time_utils import normalize_timestamp

from database import monitoring_repository
from database import topology_repository
from database import alert_repository

from database.db_manager import create_connection
from database.migration_manager import run_migrations

from intelligence.feature_extractor import FeatureExtractor
from intelligence.security_features import SecurityFeatures

from monitoring.measurement_window import MeasurementWindow
from monitoring.processing_job import ProcessingJob
from monitoring.security_result_handler import SecurityResultHandler
from monitoring.traffic_metrics import TrafficMetrics

from topology.topology_limits import TopologyLimits


class TopologyIntegrationTests(unittest.TestCase):

    A = "192.0.2.1"
    B = "198.51.100.1"
    C = "203.0.113.1"

    def setUp(self):

        directory = TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        self.directory = Path(directory.name)

        self.database_path = (
            self.directory / "integration.db"
        )

        run_migrations(self.database_path)

        for repository in (
            monitoring_repository,
            topology_repository,
            alert_repository
        ):

            patcher = patch.object(
                repository,
                "get_connection",
                self.connection
            )

            patcher.start()

            self.addCleanup(patcher.stop)

        self.run_id = monitoring_repository.start_run(
            "integration-test"
        )

        run = monitoring_repository.get_run(
            self.run_id
        )

        self.start = normalize_timestamp(
            run["started_at"]
        )

        self.queue = BoundedEventQueue()

        self.handler = SecurityResultHandler(
            self.run_id,
            self.queue
        )

    def connection(self):

        return create_connection(
            self.database_path
        )

    def make_row(
        self,
        source=None,
        destination=None
    ):

        return [
            "100",
            source or self.A,
            destination or self.B,
            "", "", "443", "",
            "1", "0", "", ""
        ]

    def extract(self, rows, limits=None):

        buffer = StringIO()

        csv.writer(buffer).writerows(rows)

        buffer.seek(0)

        return FeatureExtractor(
            topology_limits=limits
        ).parse_lines(
            buffer,
            duration_seconds=5
        )

    def process(self, sequence, features):

        start = self.start + timedelta(
            seconds=(sequence - 1) * 5
        )

        end = start + timedelta(seconds=5)

        job = ProcessingJob(
            sequence,
            self.directory / f"capture_{sequence}.pcapng",
            MeasurementWindow(start, end)
        )

        return self.handler(job, features)

    def summary(self):

        return topology_repository.get_topology_summary(
            self.run_id
        )

    def stats(self):

        return self.handler.statistics()["topology"]

    def test_single_pass_discovery(self):

        features = self.extract(
            [self.make_row()]
        )

        self.assertEqual(
            features.metrics.packet_count, 1
        )

        self.assertEqual(features.tcp_packets, 1)

        self.assertEqual(
            features.topology.endpoint_count, 2
        )

        self.assertEqual(
            features.topology.connection_count, 1
        )

    def test_ipv6_discovery(self):

        features = self.extract([
            [
                "100", "", "",
                "2001:db8::1",
                "2001:db8::2",
                "", "53", "", "", "", ""
            ]
        ])

        self.assertEqual(features.ipv6_packets, 1)

        self.assertEqual(
            features.topology.endpoint_count, 2
        )

    def test_non_ip_coverage(self):

        features = self.extract([
            self.make_row(),
            ["100"] + [""] * 10
        ])

        self.assertEqual(features.non_ip_packets, 1)

        self.assertEqual(
            features.topology.packet_coverage_percent,
            50.0
        )

    def test_empty_window(self):

        features = self.extract([])

        self.assertEqual(
            features.topology.endpoint_count, 0
        )

        self.process(1, features)

        self.assertEqual(
            self.summary()["processed_windows"], 1
        )

    def test_metric_id_available(self):

        features = self.extract(
            [self.make_row()]
        )

        result = self.process(1, features)

        self.assertIs(type(result["metric_id"]), int)

        self.assertGreater(result["metric_id"], 0)

    def test_automatic_persistence(self):

        self.process(
            1,
            self.extract([self.make_row()])
        )

        summary = self.summary()

        self.assertEqual(summary["endpoint_count"], 2)

        self.assertEqual(summary["connection_count"], 1)

        self.assertEqual(summary["mapped_packets"], 1)

        self.assertEqual(
            self.stats()["persisted_windows"], 1
        )

    def test_cumulative_persistence(self):

        features = self.extract(
            [self.make_row()]
        )

        self.process(1, features)

        self.process(2, features)

        summary = self.summary()

        self.assertEqual(summary["endpoint_count"], 2)

        self.assertEqual(summary["mapped_packets"], 2)

        self.assertEqual(summary["mapped_bytes"], 200)

        self.assertEqual(
            self.stats()["new_endpoints"], 2
        )

    def test_extraction_capacity_failure(self):

        features = self.extract(
            [
                self.make_row(),
                self.make_row(self.A, self.C)
            ],
            TopologyLimits(max_endpoints=2)
        )

        self.assertIsNone(features.topology)

        self.assertIsNotNone(features.topology_error)

        self.assertEqual(
            features.metrics.packet_count, 2
        )

        self.assertEqual(features.tcp_packets, 2)

    def test_extraction_failure_reporting(self):

        features = self.extract(
            [self.make_row()],
            TopologyLimits(max_endpoints=1)
        )

        self.process(1, features)

        self.assertEqual(
            self.stats()["failed_windows"], 1
        )

        self.assertEqual(
            self.handler.statistics()["persisted"], 1
        )

        self.assertEqual(
            self.summary()["processed_windows"], 0
        )

    def test_missing_topology_compatibility(self):

        features = SecurityFeatures(
            metrics=TrafficMetrics(0, 0, 5)
        )

        self.process(1, features)

        self.assertEqual(
            self.stats()["skipped_windows"], 1
        )

    def test_storage_failure_isolation(self):

        features = self.extract(
            [self.make_row()]
        )

        with patch.object(
            topology_repository,
            "record_topology",
            side_effect=sqlite3.OperationalError(
                "Simulated storage failure"
            )
        ):

            self.process(1, features)

        self.assertEqual(
            self.stats()["failed_windows"], 1
        )

        self.assertEqual(
            self.handler.statistics()["persisted"], 1
        )

        self.process(2, features)

        self.assertEqual(
            self.stats()["persisted_windows"], 1
        )

    def test_persistent_endpoint_capacity(self):

        original = topology_repository.record_topology

        def bounded_record(*args, **kwargs):

            return original(
                *args,
                **kwargs,
                limits=TopologyLimits(
                    max_persistent_endpoints=2
                )
            )

        with patch.object(
            topology_repository,
            "record_topology",
            side_effect=bounded_record
        ):

            self.process(
                1,
                self.extract([self.make_row()])
            )

            self.process(
                2,
                self.extract([
                    self.make_row(self.A, self.C)
                ])
            )

        self.assertEqual(
            self.stats()["failed_windows"], 1
        )

        self.assertEqual(
            self.summary()["endpoint_count"], 2
        )

        self.assertIsNone(
            topology_repository.get_endpoint(
                self.run_id, self.C
            )
        )

    def test_persistent_connection_capacity(self):

        original = topology_repository.record_topology

        def bounded_record(*args, **kwargs):

            return original(
                *args,
                **kwargs,
                limits=TopologyLimits(
                    max_persistent_connections=1
                )
            )

        with patch.object(
            topology_repository,
            "record_topology",
            side_effect=bounded_record
        ):

            self.process(
                1,
                self.extract([self.make_row()])
            )

            self.process(
                2,
                self.extract([
                    self.make_row(self.B, self.A)
                ])
            )

        self.assertEqual(
            self.stats()["failed_windows"], 1
        )

        self.assertEqual(
            self.summary()["connection_count"], 1
        )

        endpoint = topology_repository.get_endpoint(
            self.run_id, self.A
        )

        self.assertEqual(endpoint["sent_packets"], 1)

        self.assertEqual(
            endpoint["received_packets"], 0
        )

    def test_integer_boundary(self):

        maximum = topology_repository.SQLITE_MAX_INTEGER

        topology_repository.validate_counter_addition(
            maximum - 1, 1
        )

        with self.assertRaises(OverflowError):

            topology_repository.validate_counter_addition(
                maximum, 1
            )

    def test_integer_overflow_transaction(self):

        features = self.extract(
            [self.make_row()]
        )

        self.process(1, features)

        maximum = topology_repository.SQLITE_MAX_INTEGER

        with closing(self.connection()) as connection:

            connection.execute(
                """
                UPDATE network_endpoints
                SET sent_bytes = ?
                WHERE run_id = ?
                  AND address = ?
                """,
                (maximum, self.run_id, self.A)
            )

            connection.commit()

        self.process(2, features)

        self.assertEqual(
            self.stats()["failed_windows"], 1
        )

        endpoint = topology_repository.get_endpoint(
            self.run_id, self.A
        )

        self.assertEqual(endpoint["sent_bytes"], maximum)

        self.assertEqual(endpoint["sent_packets"], 1)

        self.assertEqual(
            self.summary()["processed_windows"], 1
        )

    def test_missing_window_coverage(self):

        self.process(
            1,
            self.extract([self.make_row()])
        )

        self.process(
            2,
            self.extract(
                [self.make_row()],
                TopologyLimits(max_endpoints=1)
            )
        )

        summary = self.summary()

        self.assertEqual(summary["total_windows"], 2)
        self.assertEqual(summary["processed_windows"], 1)
        self.assertEqual(summary["missing_windows"], 1)
        self.assertEqual(summary["total_captured_packets"], 2)
        self.assertEqual(summary["mapped_packets"], 1)
        self.assertEqual(summary["overall_unmapped_packets"], 1)

        self.assertEqual(
            summary["packet_coverage_percent"], 100.0
        )

        self.assertEqual(
            summary["overall_packet_coverage_percent"], 50.0
        )

        self.assertEqual(
            summary["window_coverage_percent"], 50.0
        )

    def test_empty_run_coverage(self):

        summary = self.summary()

        self.assertEqual(summary["total_windows"], 0)
        self.assertEqual(summary["missing_windows"], 0)

        self.assertEqual(
            summary["overall_packet_coverage_percent"], 0.0
        )

        self.assertEqual(
            summary["window_coverage_percent"], 0.0
        )

    def test_complete_window_coverage(self):

        self.process(
            1,
            self.extract([self.make_row()])
        )

        summary = self.summary()

        self.assertEqual(summary["missing_windows"], 0)

        self.assertEqual(
            summary["overall_packet_coverage_percent"], 100.0
        )

        self.assertEqual(
            summary["window_coverage_percent"], 100.0
        )

    def test_database_integrity(self):

        self.process(
            1,
            self.extract([self.make_row()])
        )

        with closing(self.connection()) as connection:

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
