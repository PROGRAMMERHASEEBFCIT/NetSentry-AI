"""Automated subprocess lifecycle tests."""

import sys
import unittest

from time import sleep, monotonic
from concurrent.futures import ThreadPoolExecutor

from monitoring.process_manager import ManagedProcess


class ProcessManagerTests(unittest.TestCase):

    def setUp(self):

        self.manager = ManagedProcess()

        self.addCleanup(self.manager.stop)

    def start_sleeping_process(self):

        return self.manager.start([
            sys.executable,
            "-c",
            "import time; time.sleep(60)"
        ])

    def wait_for_exit(self, timeout=5):

        deadline = monotonic() + timeout

        while monotonic() < deadline:

            code = self.manager.poll()

            if code is not None:
                return code

            sleep(0.01)

        self.fail("Process did not exit in time.")

    def test_initial_state(self):

        self.assertFalse(
            self.manager.is_running()
        )

        self.assertIsNone(
            self.manager.poll()
        )

    def test_process_start(self):

        pid = self.start_sleeping_process()

        self.assertGreater(pid, 0)

        self.assertTrue(
            self.manager.is_running()
        )

    def test_duplicate_start(self):

        self.start_sleeping_process()

        with self.assertRaises(RuntimeError):

            self.start_sleeping_process()

    def test_process_stop(self):

        self.start_sleeping_process()

        code = self.manager.stop()

        self.assertIsInstance(code, int)

        self.assertFalse(
            self.manager.is_running()
        )

    def test_stop_inactive_process(self):

        self.assertIsNone(
            self.manager.stop()
        )

    def test_repeated_stop(self):

        self.start_sleeping_process()

        first = self.manager.stop()
        second = self.manager.stop()

        self.assertEqual(first, second)

    def test_successful_exit(self):

        self.manager.start([
            sys.executable,
            "-c",
            "raise SystemExit(0)"
        ])

        self.assertEqual(
            self.wait_for_exit(),
            0
        )

    def test_failed_exit(self):

        self.manager.start([
            sys.executable,
            "-c",
            "raise SystemExit(7)"
        ])

        self.assertEqual(
            self.wait_for_exit(),
            7
        )

    def test_restart_after_stop(self):

        self.start_sleeping_process()

        self.manager.stop()

        self.start_sleeping_process()

        self.assertTrue(
            self.manager.is_running()
        )

    def test_invalid_command_type(self):

        with self.assertRaises(TypeError):

            self.manager.start("invalid command")

    def test_empty_command(self):

        with self.assertRaises(ValueError):

            self.manager.start([])

    def test_invalid_arguments(self):

        for command in [
            [sys.executable, None],
            [sys.executable, ""],
            [sys.executable, "\x00"]
        ]:

            with self.subTest(command=command):

                with self.assertRaises(ValueError):

                    self.manager.start(command)

    def test_invalid_timeout(self):

        for timeout in [
            0, -1, True, "5",
            float("nan"), float("inf")
        ]:

            with self.subTest(timeout=timeout):

                with self.assertRaises(ValueError):

                    self.manager.stop(timeout)

    def test_process_statistics(self):

        pid = self.start_sleeping_process()

        stats = self.manager.statistics()

        self.assertEqual(stats["pid"], pid)

        self.assertTrue(stats["running"])

        self.assertIsNone(stats["return_code"])

    def test_elapsed_time_freezes(self):

        self.start_sleeping_process()

        self.manager.stop()

        first = self.manager.statistics()

        sleep(0.05)

        second = self.manager.statistics()

        self.assertEqual(
            first["elapsed_seconds"],
            second["elapsed_seconds"]
        )

    def test_concurrent_start_requests(self):

        def request_start(_):

            try:

                self.start_sleeping_process()

                return True

            except RuntimeError:

                return False

        with ThreadPoolExecutor(
            max_workers=8
        ) as executor:

            results = list(
                executor.map(
                    request_start,
                    range(8)
                )
            )

        self.assertEqual(sum(results), 1)

    def test_missing_executable(self):

        with self.assertRaises(FileNotFoundError):

            self.manager.start([
                "/nonexistent/netsentry-test-executable"
            ])

        self.assertFalse(
            self.manager.is_running()
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
