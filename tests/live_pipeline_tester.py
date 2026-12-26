"""Regression tests for automated live monitoring."""

import sqlite3
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import closing

from core.event_queue import BoundedEventQueue

from database import monitoring_repository as repository
from database.connection_manager import (
    configure_database,
    create_connection
)
from database.migration_manager import run_migrations

from monitoring.capture_config import CaptureConfig
from monitoring.measurement_window import MeasurementWindowClock
from monitoring.processing_job import ProcessingJob
from monitoring.processing_worker import ProcessingWorker
from monitoring.notification_reader import CaptureNotificationReader
from monitoring.result_handler import PersistentResultHandler
from monitoring.traffic_metrics import TrafficMetrics
from monitoring.live_pipeline import LiveMonitoringPipeline


class FakeCollector:

    def analyze(self, path, duration_seconds):

        return TrafficMetrics(
            10,
            1000,
            duration_seconds
        )


class MeasurementWindowTests(unittest.TestCase):

    def setUp(self):

        self.clock = MeasurementWindowClock(
            "2026-01-01T00:00:00+00:00",
            100.0
        )

    def test_first_window(self):

        window = self.clock.advance(105.0)

        self.assertEqual(
            window.duration_seconds,
            5.0
        )

    def test_consecutive_windows(self):

        first = self.clock.advance(105.0)
        second = self.clock.advance(108.0)

        self.assertEqual(first.end, second.start)
        self.assertEqual(second.duration_seconds, 3.0)

    def test_partial_window(self):

        window = self.clock.advance(100.25)

        self.assertEqual(
            window.duration_seconds,
            0.25
        )

    def test_duplicate_boundary(self):

        self.clock.advance(105.0)

        with self.assertRaises(ValueError):
            self.clock.advance(105.0)

    def test_backward_boundary(self):

        with self.assertRaises(ValueError):
            self.clock.advance(99.0)

    def test_invalid_boundaries(self):

        for value in (
            float("nan"),
            float("inf"),
            True,
            "105"
        ):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):
                    self.clock.advance(value)

    def test_recovery_after_invalid_boundary(self):

        self.clock.advance(105.0)

        with self.assertRaises(ValueError):
            self.clock.advance(104.0)

        window = self.clock.advance(110.0)

        self.assertEqual(window.duration_seconds, 5.0)


class ProcessingWorkerTests(unittest.TestCase):

    def setUp(self):

        self.results = []

        self.clock = MeasurementWindowClock(
            "2026-01-01T00:00:00+00:00",
            100.0
        )

        self.worker = ProcessingWorker(
            on_result=lambda job, metrics:
                self.results.append(job.sequence),
            collector=FakeCollector(),
            capacity=10
        )

        self.worker.start()

        self.addCleanup(
            lambda: self.assertTrue(
                self.worker.stop(timeout=10)
            )
        )

    def make_job(self, sequence):

        return ProcessingJob(
            sequence=sequence,
            capture_path=Path(
                f"capture_{sequence}.pcapng"
            ),
            window=self.clock.advance(
                100.0 + sequence * 5
            )
        )

    def test_ordered_processing(self):

        for sequence in range(1, 4):

            self.assertTrue(
                self.worker.submit(
                    self.make_job(sequence)
                )
            )

        self.assertTrue(self.worker.stop(timeout=10))

        self.assertEqual(self.results, [1, 2, 3])

    def test_duplicate_job(self):

        job = self.make_job(1)

        self.assertTrue(self.worker.submit(job))
        self.assertFalse(self.worker.submit(job))

        self.assertTrue(self.worker.stop(timeout=10))

        self.assertEqual(self.results, [1])

    def test_graceful_shutdown(self):

        self.worker.submit(self.make_job(1))

        self.assertTrue(self.worker.stop(timeout=10))

        stats = self.worker.statistics()

        self.assertFalse(stats["running"])
        self.assertEqual(stats["pending"], 0)
        self.assertEqual(stats["processed"], 1)

    def test_callback_failure(self):

        def failing_callback(job, metrics):

            raise RuntimeError("Simulated callback failure")

        worker = ProcessingWorker(
            on_result=failing_callback,
            collector=FakeCollector()
        )

        worker.start()

        try:

            self.assertTrue(
                worker.submit(self.make_job(1))
            )

        finally:

            self.assertTrue(worker.stop(timeout=10))

        stats = worker.statistics()

        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["processed"], 0)
        self.assertIsNotNone(stats["last_error"])


class NotificationReaderTests(unittest.TestCase):

    def setUp(self):

        self.temporary = TemporaryDirectory()

        self.addCleanup(self.temporary.cleanup)

        self.root = Path(self.temporary.name)

        self.directory = self.root / "session"
        self.directory.mkdir()

        self.first = (
            self.directory /
            "capture_00001_20260101000000.pcapng"
        )

        self.third = (
            self.directory /
            "capture_00003_20260101000010.pcapng"
        )

        self.first.touch()
        self.third.touch()

        clock = MeasurementWindowClock(
            "2026-01-01T00:00:00+00:00",
            100.0
        )

        self.worker = ProcessingWorker(
            on_result=lambda job, metrics: None,
            collector=FakeCollector()
        )

        self.worker.start()

        self.addCleanup(
            lambda: self.assertTrue(
                self.worker.stop(timeout=10)
            )
        )

        self.reader = CaptureNotificationReader(
            self.directory,
            clock,
            self.worker
        )

    def test_valid_notification(self):

        job = self.reader.handle_notification(
            str(self.first),
            observed_at=105.0
        )

        self.assertEqual(job.sequence, 1)

    def test_duplicate_notification(self):

        self.reader.handle_notification(
            str(self.first),
            observed_at=105.0
        )

        with self.assertRaises(ValueError):

            self.reader.handle_notification(
                str(self.first),
                observed_at=110.0
            )

    def test_missing_sequence(self):

        with self.assertRaises(ValueError):

            self.reader.handle_notification(
                str(self.third),
                observed_at=105.0
            )

    def test_missing_file(self):

        with self.assertRaises(FileNotFoundError):

            self.reader.handle_notification(
                str(self.directory / "missing.pcapng"),
                observed_at=105.0
            )

    def test_outside_directory(self):

        outside = self.root / self.first.name
        outside.touch()

        with self.assertRaises(ValueError):

            self.reader.handle_notification(
                str(outside),
                observed_at=105.0
            )

    def test_symbolic_link(self):

        link = self.directory / "link.pcapng"
        link.symlink_to(self.first)

        with self.assertRaises(ValueError):

            self.reader.handle_notification(
                str(link),
                observed_at=105.0
            )


class PersistenceTests(unittest.TestCase):

    def setUp(self):

        self.temporary = TemporaryDirectory()

        self.addCleanup(self.temporary.cleanup)

        self.database_path = (
            Path(self.temporary.name) / "test.db"
        )

        configure_database(self.database_path)
        run_migrations(self.database_path)

        connection_patch = patch.object(
            repository,
            "get_connection",
            side_effect=lambda: create_connection(
                self.database_path
            )
        )

        connection_patch.start()

        self.addCleanup(connection_patch.stop)

        self.run_id = repository.start_run("test0")

        run = repository.get_run(self.run_id)

        self.clock = MeasurementWindowClock(
            run["started_at"],
            100.0
        )

        self.queue = BoundedEventQueue(capacity=1)

        self.handler = PersistentResultHandler(
            self.run_id,
            self.queue
        )

    def make_job(self, sequence):

        return ProcessingJob(
            sequence=sequence,
            capture_path=Path(
                f"capture_{sequence}.pcapng"
            ),
            window=self.clock.advance(
                100.0 + sequence * 5
            )
        )

    def test_timestamp_conversion_and_persistence(self):

        job = self.make_job(1)

        self.handler(
            job,
            TrafficMetrics(10, 1000, 5.0)
        )

        records = repository.get_recent_metrics(
            self.run_id
        )

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["packet_count"], 10)

    def test_event_overflow_preserves_database(self):

        for sequence in range(1, 4):

            self.handler(
                self.make_job(sequence),
                TrafficMetrics(10, 1000, 5.0)
            )

        stats = self.handler.statistics()

        self.assertEqual(stats["persisted"], 3)
        self.assertEqual(stats["published"], 1)
        self.assertEqual(stats["event_rejections"], 2)

        run = repository.get_run(self.run_id)

        self.assertEqual(run["total_packets"], 30)
        self.assertEqual(run["total_bytes"], 3000)

    def test_duplicate_persistence(self):

        job = self.make_job(1)

        metrics = TrafficMetrics(10, 1000, 5.0)

        self.handler(job, metrics)

        with self.assertRaises(ValueError):
            self.handler(job, metrics)

        records = repository.get_recent_metrics(
            self.run_id
        )

        self.assertEqual(len(records), 1)

    def test_database_failure(self):

        job = self.make_job(1)

        with patch.object(
            repository,
            "record_metric",
            side_effect=sqlite3.OperationalError(
                "Simulated database failure"
            )
        ):

            with self.assertRaises(
                sqlite3.OperationalError
            ):

                self.handler(
                    job,
                    TrafficMetrics(10, 1000, 5.0)
                )

        stats = self.handler.statistics()

        self.assertEqual(stats["persisted"], 0)
        self.assertEqual(stats["published"], 0)
        self.assertEqual(stats["last_sequence"], 0)
        self.assertEqual(len(self.queue.drain()), 0)

    def test_database_integrity(self):

        self.handler(
            self.make_job(1),
            TrafficMetrics(10, 1000, 5.0)
        )

        repository.finish_run(
            self.run_id,
            status="stopped"
        )

        with closing(
            create_connection(self.database_path)
        ) as connection:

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


class LivePipelineTests(unittest.TestCase):

    def test_initial_state(self):

        stats = LiveMonitoringPipeline().statistics()

        self.assertEqual(stats["status"], "idle")
        self.assertFalse(stats["running"])
        self.assertFalse(stats["capture_active"])
        self.assertIsNone(stats["run_id"])

    def test_invalid_configuration(self):

        pipeline = LiveMonitoringPipeline()

        with self.assertRaises(TypeError):
            pipeline.run("invalid")

    def test_invalid_duration(self):

        pipeline = LiveMonitoringPipeline()

        config = CaptureConfig(interface="test0")

        with self.assertRaises(ValueError):
            pipeline.run(config, duration_seconds=-1)

    def test_startup_failure(self):

        pipeline = LiveMonitoringPipeline()

        config = CaptureConfig(interface="test0")

        with patch(
            "monitoring.live_pipeline."
            "ContinuousCaptureController._validate_interface",
            side_effect=ValueError("Simulated invalid interface")
        ):

            with self.assertRaises(RuntimeError):
                pipeline.run(config, duration_seconds=5)

        stats = pipeline.statistics()

        self.assertEqual(stats["status"], "failed")
        self.assertFalse(stats["running"])
        self.assertFalse(stats["capture_active"])
        self.assertIsNone(stats["run_id"])


if __name__ == "__main__":

    unittest.main(verbosity=2)
