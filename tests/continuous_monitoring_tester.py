"""Regression tests for continuous monitoring components."""

import unittest
from contextlib import contextmanager
import subprocess

from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import timedelta
from unittest.mock import patch, Mock

from monitoring.capture_config import CaptureConfig
from monitoring.capture_controller import ContinuousCaptureController
from monitoring.capture_tracker import CaptureFileTracker
from monitoring.monitoring_engine import MonitoringEngine
from monitoring.state_manager import MonitoringState
from monitoring.traffic_metrics import TrafficMetrics
from monitoring.traffic_collector import TrafficCollector
from monitoring.measurement_publisher import MeasurementPublisher

from core.event_queue import BoundedEventQueue
from core.events import EventType
from core.time_utils import utc_now, normalize_timestamp, format_timestamp

from database import monitoring_repository as repository
from database.connection_manager import (
    create_connection,
    configure_database
)
from database.migration_manager import run_migrations


class CaptureConfigTests(unittest.TestCase):

    def test_defaults(self):
        config = CaptureConfig("test0")
        self.assertEqual(config.rotation_seconds, 5)
        self.assertEqual(config.max_files, 10)

    def test_storage_budget(self):
        config = CaptureConfig("test0")
        self.assertEqual(config.storage_budget_kb, 200000)

    def test_invalid_interface(self):
        for interface in ("", "-invalid", "eth0;test"):
            with self.subTest(interface=interface):
                with self.assertRaises(ValueError):
                    CaptureConfig(interface)

    def test_invalid_rotation(self):
        for duration in (0, -1, 301):
            with self.subTest(duration=duration):
                with self.assertRaises(ValueError):
                    CaptureConfig(
                        "test0",
                        rotation_seconds=duration
                    )

        with self.assertRaises(TypeError):
            CaptureConfig(
                "test0",
                rotation_seconds=True
            )

    def test_excessive_storage(self):
        with self.assertRaises(ValueError):
            CaptureConfig(
                "test0",
                file_size_kb=100000,
                max_files=100
            )


class CaptureControllerTests(unittest.TestCase):

    def setUp(self):
        self.controller = ContinuousCaptureController()

    def test_initial_state(self):
        self.assertFalse(self.controller.is_running())
        self.assertEqual(
            self.controller.statistics()["file_count"], 0
        )

    def test_command_construction(self):
        command = self.controller._build_command(
            "/usr/bin/dumpcap",
            CaptureConfig("test0"),
            Path("/tmp/test_capture")
        )
        self.assertIn("-p", command)
        self.assertIn("duration:5", command)
        self.assertIn("filesize:20000", command)
        self.assertIn("files:10", command)
        self.assertNotIn("-a", command)

    def test_invalid_interface(self):
        with patch(
            "monitoring.capture_controller.socket.if_nametoindex",
            side_effect=OSError("Interface not found")
        ):
            with self.assertRaises(ValueError):
                self.controller._validate_interface("test0")

    def test_any_interface_rejected(self):
        with self.assertRaises(ValueError):
            self.controller._validate_interface("any")


class MonitoringEngineTests(unittest.TestCase):

    def setUp(self):
        self.engine = MonitoringEngine()
        self.config = CaptureConfig("test0")

    def test_initial_state(self):
        self.assertEqual(
            self.engine.state,
            MonitoringState.IDLE
        )
        self.assertFalse(self.engine.check_health())

    def test_startup_failure_and_reset(self):
        with patch.object(
            self.engine._controller,
            "start",
            side_effect=RuntimeError("Startup failed")
        ):
            with self.assertRaises(RuntimeError):
                self.engine.start(self.config)

        self.assertEqual(
            self.engine.state,
            MonitoringState.FAILED
        )

        self.engine.reset()

        self.assertEqual(
            self.engine.state,
            MonitoringState.IDLE
        )

        events = self.engine.drain_events()

        self.assertEqual(len(events), 4)
        self.assertEqual(
            events[2].event_type,
            EventType.SYSTEM_ERROR
        )

    def test_normal_lifecycle(self):
        controller = Mock()

        controller.start.return_value = {
            "session_id": "synthetic"
        }

        controller.statistics.return_value = {
            "running": True,
            "file_count": 1
        }

        controller.stop.return_value = 0
        controller.is_running.return_value = False

        self.engine._controller = controller

        self.engine.start(self.config)

        self.assertEqual(
            self.engine.state,
            MonitoringState.RUNNING
        )

        self.engine.stop()

        self.assertEqual(
            self.engine.state,
            MonitoringState.IDLE
        )

        transitions = [
            event.payload["current_state"]
            for event in self.engine.drain_events()
        ]

        self.assertEqual(
            transitions,
            ["starting", "running", "stopping", "idle"]
        )

    def test_stop_while_idle(self):
        with self.assertRaises(RuntimeError):
            self.engine.stop()

    def test_unexpected_process_exit(self):
        controller = Mock()

        controller.start.return_value = {
            "session_id": "synthetic"
        }

        controller.statistics.side_effect = [
            {"running": True, "file_count": 1},
            {"running": False, "return_code": 7}
        ]

        self.engine._controller = controller

        self.engine.start(self.config)

        self.assertFalse(self.engine.check_health())

        self.assertEqual(
            self.engine.state,
            MonitoringState.FAILED
        )


class TrafficMetricsTests(unittest.TestCase):

    def test_packet_rate(self):
        self.assertEqual(
            TrafficMetrics(100, 25000, 5).packets_per_second,
            20
        )

    def test_bandwidth(self):
        self.assertEqual(
            TrafficMetrics(100, 25000, 5).bits_per_second,
            40000
        )

    def test_average_packet_size(self):
        self.assertEqual(
            TrafficMetrics(100, 25000, 5).average_packet_size,
            250
        )

    def test_empty_traffic(self):
        metrics = TrafficMetrics(0, 0, 5)
        self.assertEqual(metrics.packets_per_second, 0)
        self.assertEqual(metrics.bits_per_second, 0)
        self.assertEqual(metrics.average_packet_size, 0)

    def test_invalid_measurements(self):
        invalid = [
            (-1, 100, 5),
            (10, -1, 5),
            (10, 100, 0),
            (10, 100, float("inf")),
            (10, 100, float("nan")),
            (0, 100, 5)
        ]

        for values in invalid:
            with self.subTest(values=values):
                with self.assertRaises(ValueError):
                    TrafficMetrics(*values)


class TrafficCollectorTests(unittest.TestCase):

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.path = Path(temporary.name) / "test.pcapng"
        self.path.touch()

        self.collector = TrafficCollector()

    def analyze_mock_output(self, output, return_code=0):

        @contextmanager
        def mock_open_lines(command):

            def generate_lines():

                yield from output.splitlines()

                if return_code:

                    raise RuntimeError(
                        f"Subprocess failed with code "
                        f"{return_code}: Synthetic error"
                    )

            yield generate_lines()

        with patch.object(
            self.collector,
            "_find_tshark",
            return_value="/usr/bin/tshark"
        ), patch.object(
            self.collector._reader,
            "open_lines",
            side_effect=mock_open_lines
        ):
            return self.collector.analyze(self.path, 5)

    def test_normal_capture(self):
        metrics = self.analyze_mock_output("100\n200\n300\n")
        self.assertEqual(metrics.packet_count, 3)
        self.assertEqual(metrics.byte_count, 600)

    def test_empty_capture(self):
        metrics = self.analyze_mock_output("")
        self.assertEqual(metrics.packet_count, 0)
        self.assertEqual(metrics.byte_count, 0)

    def test_tshark_failure(self):
        with self.assertRaises(RuntimeError):
            self.analyze_mock_output("", return_code=1)

    def test_invalid_frame_length(self):
        with self.assertRaises(ValueError):
            self.analyze_mock_output("-100\n")

    def test_missing_capture(self):
        with self.assertRaises(FileNotFoundError):
            self.collector.analyze(
                self.path.parent / "missing.pcapng",
                5
            )


class CaptureTrackerTests(unittest.TestCase):

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.directory = Path(temporary.name)
        self.tracker = CaptureFileTracker(self.directory)

    def create_file(self, sequence):
        path = self.directory / (
            f"capture_{sequence:05d}_"
            "20260101000000.pcapng"
        )
        path.touch()

    def test_active_file_exclusion(self):
        for sequence in (1, 2, 3):
            self.create_file(sequence)

        pending = self.tracker.pending_files(True)

        self.assertEqual(
            [sequence for sequence, path in pending],
            [1, 2]
        )

    def test_duplicate_prevention(self):
        self.create_file(1)
        self.tracker.mark_processed(1)
        self.assertEqual(
            self.tracker.pending_files(False), []
        )

    def test_missing_sequences(self):
        self.tracker.mark_processed(4)
        self.assertEqual(
            self.tracker.statistics()["missing_files"], 3
        )

    def test_out_of_order_rejection(self):
        self.tracker.mark_processed(2)
        with self.assertRaises(ValueError):
            self.tracker.mark_processed(1)

    def test_final_file_discovery(self):
        self.create_file(1)

        self.assertEqual(
            self.tracker.pending_files(True), []
        )

        self.assertEqual(
            len(self.tracker.pending_files(False)), 1
        )


class MeasurementPublisherTests(unittest.TestCase):

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.path = Path(temporary.name) / "test.db"

        configure_database(self.path)
        run_migrations(self.path)

        patcher = patch.object(
            repository,
            "get_connection",
            side_effect=lambda: create_connection(self.path)
        )

        patcher.start()
        self.addCleanup(patcher.stop)

        self.queue = BoundedEventQueue(capacity=1)
        self.publisher = MeasurementPublisher(self.queue)

        self.run_id = repository.start_run("test0")
        self.start = normalize_timestamp(utc_now())
        self.end = self.start + timedelta(seconds=5)

    def publish(self, metrics):
        return self.publisher.publish(
            self.run_id,
            format_timestamp(self.start),
            format_timestamp(self.end),
            metrics
        )

    def test_database_persistence(self):
        result = self.publish(TrafficMetrics(100, 25000, 5))

        self.assertTrue(result["persisted"])

        run = repository.get_run(self.run_id)

        self.assertEqual(run["total_packets"], 100)
        self.assertEqual(run["total_bytes"], 25000)

    def test_event_publication(self):
        result = self.publish(TrafficMetrics(10, 1000, 5))

        self.assertTrue(result["event_published"])

        event = self.queue.consume()

        self.assertEqual(
            event.event_type,
            EventType.TRAFFIC_METRIC
        )

        self.assertEqual(event.run_id, self.run_id)

    def test_queue_overflow(self):
        self.publish(TrafficMetrics(10, 1000, 5))

        self.start = self.end
        self.end = self.start + timedelta(seconds=5)

        result = self.publish(TrafficMetrics(10, 1000, 5))

        self.assertTrue(result["persisted"])
        self.assertFalse(result["event_published"])

        run = repository.get_run(self.run_id)

        self.assertEqual(run["total_packets"], 20)
        self.assertEqual(self.queue.statistics()["rejected"], 1)

    def test_duration_mismatch(self):
        with self.assertRaises(ValueError):
            self.publish(TrafficMetrics(10, 1000, 10))

        self.assertEqual(len(self.queue), 0)

        run = repository.get_run(self.run_id)
        self.assertEqual(run["total_packets"], 0)

    def test_database_failure_prevents_event(self):
        with patch.object(
            repository,
            "record_metric",
            side_effect=RuntimeError("Database failure")
        ):
            with self.assertRaises(RuntimeError):
                self.publish(TrafficMetrics(10, 1000, 5))

        self.assertEqual(len(self.queue), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
