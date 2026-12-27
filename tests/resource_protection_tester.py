"""Regression tests for resource protection and recovery."""

import os
import sys
import unittest

from dataclasses import replace
from unittest.mock import patch

from core.resource_limits import (
    ResourceLimits,
    DEFAULT_RESOURCE_LIMITS
)

from core.resource_errors import (
    ResourceLimitExceeded,
    AnalysisTimeoutError
)

from monitoring.bounded_subprocess import BoundedSubprocessReader
from monitoring.processing_worker import ProcessingWorker
from monitoring.traffic_metrics import TrafficMetrics

from intelligence.detection_engine import DetectionEngine
from intelligence.detection_config import DetectionConfig
from intelligence.security_features import SecurityFeatures


class ResourceConfigurationTests(unittest.TestCase):

    def test_default_limits(self):

        limits = ResourceLimits()

        self.assertEqual(limits.max_alerts_per_window, 100)
        self.assertEqual(limits.max_packets, 250000)

    def test_zero_packet_capacity(self):

        with self.assertRaises(ValueError):

            replace(DEFAULT_RESOURCE_LIMITS, max_packets=0)

    def test_boolean_capacity(self):

        with self.assertRaises(ValueError):

            replace(
                DEFAULT_RESOURCE_LIMITS,
                max_alerts_per_window=True
            )

    def test_invalid_timeout(self):

        with self.assertRaises(ValueError):

            replace(
                DEFAULT_RESOURCE_LIMITS,
                analysis_timeout_seconds=float("inf")
            )

    def test_invalid_line_capacity(self):

        with self.assertRaises(ValueError):

            replace(
                DEFAULT_RESOURCE_LIMITS,
                max_output_bytes=100,
                max_line_bytes=101
            )

    def test_structured_resource_error(self):

        error = ResourceLimitExceeded("packets", 10, 11)

        self.assertEqual(error.resource, "packets")
        self.assertEqual(error.limit, 10)
        self.assertEqual(error.observed, 11)

        self.assertEqual(
            error.to_dict()["error_type"],
            "ResourceLimitExceeded"
        )


class BoundedSubprocessTests(unittest.TestCase):

    def setUp(self):

        self.reader = BoundedSubprocessReader(
            replace(
                DEFAULT_RESOURCE_LIMITS,
                analysis_timeout_seconds=2,
                cleanup_timeout_seconds=0.5,
                max_output_bytes=1024,
                max_line_bytes=128
            )
        )

    @staticmethod
    def command(code):

        return [sys.executable, "-u", "-c", code]

    def assert_process_stopped(self, pid):

        with self.assertRaises(ProcessLookupError):

            os.kill(pid, 0)

    def test_normal_output(self):

        with self.reader.open_lines(
            self.command("print('hello')")
        ) as lines:

            self.assertEqual(list(lines), ["hello"])

    def test_empty_output(self):

        with self.reader.open_lines(
            self.command("pass")
        ) as lines:

            self.assertEqual(list(lines), [])

    def test_unterminated_line(self):

        with self.reader.open_lines(
            self.command("print('hello', end='')")
        ) as lines:

            self.assertEqual(list(lines), ["hello"])

    def test_unicode_output(self):

        with self.reader.open_lines(
            self.command("print('café')")
        ) as lines:

            self.assertEqual(list(lines), ["café"])

    def test_nonzero_exit(self):

        with self.assertRaisesRegex(RuntimeError, "code 7"):

            with self.reader.open_lines(
                self.command("import sys; sys.exit(7)")
            ) as lines:

                list(lines)

    def test_output_capacity(self):

        with self.assertRaises(ResourceLimitExceeded):

            with self.reader.open_lines(
                self.command(
                    "for i in range(100): print('x' * 50)"
                )
            ) as lines:

                list(lines)

    def test_line_capacity(self):

        with self.assertRaises(ResourceLimitExceeded):

            with self.reader.open_lines(
                self.command("print('x' * 129)")
            ) as lines:

                list(lines)

    def test_timeout_cleanup(self):

        pid = None

        with self.assertRaises(AnalysisTimeoutError):

            with self.reader.open_lines(
                self.command(
                    "import os, time; "
                    "print(os.getpid()); time.sleep(60)"
                )
            ) as lines:

                pid = int(next(lines))

                list(lines)

        self.assertIsNotNone(pid)

        self.assert_process_stopped(pid)

    def test_forced_termination(self):

        pid = None

        with self.assertRaises(AnalysisTimeoutError):

            with self.reader.open_lines(
                self.command(
                    "import os, signal, time; "
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    "print(os.getpid()); time.sleep(60)"
                )
            ) as lines:

                pid = int(next(lines))

                list(lines)

        self.assertIsNotNone(pid)

        self.assert_process_stopped(pid)

    def test_early_consumer_exit(self):

        with self.reader.open_lines(
            self.command(
                "import os, time; "
                "print(os.getpid()); time.sleep(60)"
            )
        ) as lines:

            pid = int(next(lines))

        self.assert_process_stopped(pid)

    def test_consumer_exception(self):

        pid = None

        with self.assertRaisesRegex(ValueError, "Synthetic"):

            with self.reader.open_lines(
                self.command(
                    "import os, time; "
                    "print(os.getpid()); time.sleep(60)"
                )
            ) as lines:

                pid = int(next(lines))

                raise ValueError("Synthetic")

        self.assertIsNotNone(pid)

        self.assert_process_stopped(pid)

    def test_recovery_after_failure(self):

        with self.assertRaises(RuntimeError):

            with self.reader.open_lines(
                self.command("raise RuntimeError('failure')")
            ) as lines:

                list(lines)

        with self.reader.open_lines(
            self.command("print('recovered')")
        ) as lines:

            self.assertEqual(list(lines), ["recovered"])


def make_features(count):

    packets = count * 20

    return SecurityFeatures(
        metrics=TrafficMetrics(
            packets,
            packets * 54,
            60
        ),
        tcp_packets=packets,
        ipv4_packets=packets,
        initial_syn_packets=packets,
        unique_sources=count,
        unique_destinations=1 if count else 0,
        syn_by_source=tuple(
            (f"192.0.2.{i + 1}", 20)
            for i in range(count)
        ),
        syn_ports_by_pair=tuple(
            (
                f"192.0.2.{i + 1}",
                "198.51.100.1",
                20
            )
            for i in range(count)
        )
    )


class AlertCapacityTests(unittest.TestCase):

    def test_empty_window(self):

        self.assertEqual(
            DetectionEngine().evaluate(make_features(0)),
            ()
        )

    def test_exact_capacity(self):

        self.assertEqual(
            len(DetectionEngine().evaluate(make_features(100))),
            100
        )

    def test_capacity_exceeded(self):

        with self.assertRaises(ResourceLimitExceeded) as result:

            DetectionEngine().evaluate(make_features(101))

        self.assertEqual(result.exception.limit, 100)
        self.assertEqual(result.exception.observed, 101)

    def test_custom_capacity(self):

        engine = DetectionEngine(
            limits=replace(
                DEFAULT_RESOURCE_LIMITS,
                max_alerts_per_window=2
            )
        )

        self.assertEqual(
            len(engine.evaluate(make_features(2))),
            2
        )

        with self.assertRaises(ResourceLimitExceeded):

            engine.evaluate(make_features(3))

    def test_shared_rule_capacity(self):

        engine = DetectionEngine(
            config=DetectionConfig(high_packet_rate=1),
            limits=replace(
                DEFAULT_RESOURCE_LIMITS,
                max_alerts_per_window=3
            )
        )

        with self.assertRaises(ResourceLimitExceeded) as result:

            engine.evaluate(make_features(3))

        self.assertEqual(result.exception.observed, 4)

    def test_recovery_after_capacity_error(self):

        engine = DetectionEngine()

        with self.assertRaises(ResourceLimitExceeded):

            engine.evaluate(make_features(101))

        self.assertEqual(
            len(engine.evaluate(make_features(1))),
            1
        )


class NestedFeatureValidationTests(unittest.TestCase):

    def setUp(self):

        self.features = make_features(1)

    def test_mutable_source_collection(self):

        with self.assertRaises(TypeError):

            replace(self.features, syn_by_source=[])

    def test_mutable_pair_collection(self):

        with self.assertRaises(TypeError):

            replace(self.features, syn_ports_by_pair=[])

    def test_invalid_endpoint(self):

        with self.assertRaises(ValueError):

            replace(
                self.features,
                syn_by_source=(("invalid", 20),)
            )

    def test_duplicate_source(self):

        with self.assertRaises(ValueError):

            replace(
                self.features,
                syn_by_source=(
                    ("192.0.2.1", 10),
                    ("192.0.2.1", 10)
                )
            )

    def test_duplicate_pair(self):

        with self.assertRaises(ValueError):

            replace(
                self.features,
                syn_ports_by_pair=(
                    ("192.0.2.1", "198.51.100.1", 10),
                    ("192.0.2.1", "198.51.100.1", 10)
                )
            )

    def test_excessive_syn_total(self):

        with self.assertRaises(ValueError):

            replace(
                self.features,
                syn_by_source=(("192.0.2.1", 21),)
            )

    def test_invalid_port_count(self):

        with self.assertRaises(ValueError):

            replace(
                self.features,
                syn_ports_by_pair=(
                    ("192.0.2.1", "198.51.100.1", 65537),
                )
            )

    def test_boolean_syn_count(self):

        with self.assertRaises(ValueError):

            replace(
                self.features,
                syn_by_source=(("192.0.2.1", True),)
            )


class WorkerRecoveryTests(unittest.TestCase):

    def test_startup_failure_recovery(self):

        worker = ProcessingWorker(
            on_result=lambda job, result: None
        )

        with patch(
            "monitoring.processing_worker.Thread.start",
            side_effect=RuntimeError("Synthetic startup failure")
        ):

            with self.assertRaises(RuntimeError):

                worker.start()

        self.assertFalse(worker.statistics()["running"])

        worker.start()

        try:

            self.assertTrue(worker.statistics()["running"])

        finally:

            self.assertTrue(worker.stop(timeout=3))

    def test_repeated_shutdown(self):

        worker = ProcessingWorker(
            on_result=lambda job, result: None
        )

        worker.start()

        try:

            self.assertTrue(worker.statistics()["running"])

        finally:

            self.assertTrue(worker.stop(timeout=3))

        self.assertTrue(worker.stop(timeout=3))

        self.assertFalse(worker.statistics()["running"])


if __name__ == "__main__":

    unittest.main(verbosity=2)
