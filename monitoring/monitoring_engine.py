"""Central lifecycle coordinator for continuous monitoring."""

import time

from threading import Lock

from monitoring.capture_config import CaptureConfig

from monitoring.capture_controller import (
    ContinuousCaptureController
)

from monitoring.state_manager import (
    MonitoringState,
    MonitoringStateManager
)

from core.events import (
    NetworkEvent,
    EventType,
    EventSeverity
)

from core.event_queue import BoundedEventQueue


class MonitoringEngine:

    def __init__(self):

        self._controller = ContinuousCaptureController()

        self._state_manager = MonitoringStateManager()

        self._events = BoundedEventQueue()

        self._lock = Lock()

        self._session = None
        self._last_error = None

    @property
    def state(self):

        return self._state_manager.state

    def _publish(
        self,
        event_type,
        payload,
        severity=EventSeverity.INFORMATIONAL
    ):

        event = NetworkEvent.create(
            event_type=event_type,
            source="monitoring_engine",
            payload=payload,
            severity=severity
        )

        return self._events.publish(event)

    def _transition(self, target):

        previous, current = (
            self._state_manager.transition(target)
        )

        self._publish(
            EventType.STATE_CHANGED,
            {
                "previous_state": previous.value,
                "current_state": current.value
            }
        )

    def _fail(self, message):

        self._last_error = message

        if self.state != MonitoringState.FAILED:

            self._transition(
                MonitoringState.FAILED
            )

        self._publish(
            EventType.SYSTEM_ERROR,
            {"message": message},
            EventSeverity.HIGH
        )

    def _wait_until_ready(self, timeout=5):

        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:

            stats = self._controller.statistics()

            if not stats["running"]:

                raise RuntimeError(
                    "Capture exited during startup. "
                    f"Return code: {stats['return_code']}"
                )

            if stats["file_count"] > 0:

                return

            time.sleep(0.1)

        raise TimeoutError(
            "Capture readiness timeout."
        )

    def start(self, config):

        if not isinstance(config, CaptureConfig):

            raise TypeError(
                "Expected a CaptureConfig object."
            )

        with self._lock:

            if self.state != MonitoringState.IDLE:

                raise RuntimeError(
                    "Monitoring must be idle before starting."
                )

            self._last_error = None
            self._session = None

            self._transition(
                MonitoringState.STARTING
            )

            try:

                self._session = (
                    self._controller.start(config)
                )

                self._wait_until_ready()

                self._transition(
                    MonitoringState.RUNNING
                )

                return dict(self._session)

            except Exception as error:

                message = str(error)

                try:

                    self._controller.stop()

                except Exception as cleanup_error:

                    message += (
                        f"; Cleanup failed: {cleanup_error}"
                    )

                self._fail(message)

                raise RuntimeError(message) from error

    def stop(self):

        with self._lock:

            if self.state != MonitoringState.RUNNING:

                raise RuntimeError(
                    "Monitoring is not running."
                )

            self._transition(
                MonitoringState.STOPPING
            )

            try:

                return_code = self._controller.stop()

                if self._controller.is_running():

                    raise RuntimeError(
                        "Capture process is still running."
                    )

                if return_code != 0:

                    raise RuntimeError(
                        "Capture stopped with return code "
                        f"{return_code}."
                    )

                self._transition(
                    MonitoringState.IDLE
                )

                return return_code

            except Exception as error:

                self._fail(str(error))

                raise

    def check_health(self):

        with self._lock:

            if self.state != MonitoringState.RUNNING:

                return False

            stats = self._controller.statistics()

            if not stats["running"]:

                self._fail(
                    "Capture terminated unexpectedly. "
                    f"Return code: {stats['return_code']}"
                )

                return False

            return True

    def reset(self):

        with self._lock:

            if self.state != MonitoringState.FAILED:

                raise RuntimeError(
                    "Only failed monitoring can be reset."
                )

            if self._controller.is_running():

                self._controller.stop()

            if self._controller.is_running():

                raise RuntimeError(
                    "Cannot reset while capture is active."
                )

            self._last_error = None

            self._transition(
                MonitoringState.IDLE
            )

    def drain_events(self, limit=100):

        return self._events.drain(limit)

    def statistics(self):

        with self._lock:

            return {
                "state": self.state.value,
                "last_error": self._last_error,
                "capture": self._controller.statistics(),
                "event_queue": self._events.statistics()
            }
