"""Automated monitoring lifecycle tests."""

import unittest

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from monitoring.state_manager import (
    MonitoringState,
    MonitoringStateManager,
    InvalidStateTransition
)


class MonitoringStateTests(unittest.TestCase):

    def setUp(self):

        self.manager = MonitoringStateManager()

    def test_initial_state(self):

        self.assertEqual(
            self.manager.state,
            MonitoringState.IDLE
        )

    def test_normal_lifecycle(self):

        for state in [
            MonitoringState.STARTING,
            MonitoringState.RUNNING,
            MonitoringState.STOPPING,
            MonitoringState.IDLE
        ]:

            self.manager.transition(state)

        self.assertEqual(
            self.manager.state,
            MonitoringState.IDLE
        )

    def test_invalid_transition(self):

        with self.assertRaises(
            InvalidStateTransition
        ):

            self.manager.transition(
                MonitoringState.RUNNING
            )

    def test_duplicate_start(self):

        self.manager.transition(
            MonitoringState.STARTING
        )

        with self.assertRaises(
            InvalidStateTransition
        ):

            self.manager.transition(
                MonitoringState.STARTING
            )

    def test_failure_and_reset(self):

        self.manager.transition(
            MonitoringState.STARTING
        )

        self.manager.transition(
            MonitoringState.FAILED
        )

        self.manager.transition(
            MonitoringState.IDLE
        )

        self.assertEqual(
            self.manager.state,
            MonitoringState.IDLE
        )

    def test_cancel_startup(self):

        self.manager.transition(
            MonitoringState.STARTING
        )

        self.manager.transition(
            MonitoringState.STOPPING
        )

        self.manager.transition(
            MonitoringState.IDLE
        )

        self.assertFalse(
            self.manager.is_active()
        )

    def test_active_state(self):

        self.assertFalse(
            self.manager.is_active()
        )

        self.manager.transition(
            MonitoringState.STARTING
        )

        self.assertTrue(
            self.manager.is_active()
        )

        self.manager.transition(
            MonitoringState.RUNNING
        )

        self.assertTrue(
            self.manager.is_active()
        )

    def test_invalid_state_type(self):

        with self.assertRaises(TypeError):

            self.manager.transition("running")

    def test_can_transition(self):

        self.assertTrue(
            self.manager.can_transition(
                MonitoringState.STARTING
            )
        )

        self.assertFalse(
            self.manager.can_transition(
                MonitoringState.RUNNING
            )
        )

    def test_concurrent_start_requests(self):

        barrier = Barrier(8)

        def request_start():

            barrier.wait(timeout=5)

            try:

                self.manager.transition(
                    MonitoringState.STARTING
                )

                return True

            except InvalidStateTransition:

                return False

        with ThreadPoolExecutor(
            max_workers=8
        ) as executor:

            results = list(
                executor.map(
                    lambda _: request_start(),
                    range(8)
                )
            )

        self.assertEqual(
            sum(results),
            1
        )

        self.assertEqual(
            self.manager.state,
            MonitoringState.STARTING
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
