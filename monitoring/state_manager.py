"""Thread-safe monitoring lifecycle management."""

from enum import Enum
from threading import Lock


class MonitoringState(str, Enum):

    IDLE = "idle"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    FAILED = "failed"


class InvalidStateTransition(RuntimeError):
    """Raised when a lifecycle transition is invalid."""


ALLOWED_TRANSITIONS = {

    MonitoringState.IDLE: frozenset({
        MonitoringState.STARTING
    }),

    MonitoringState.STARTING: frozenset({
        MonitoringState.RUNNING,
        MonitoringState.STOPPING,
        MonitoringState.FAILED
    }),

    MonitoringState.RUNNING: frozenset({
        MonitoringState.STOPPING,
        MonitoringState.FAILED
    }),

    MonitoringState.STOPPING: frozenset({
        MonitoringState.IDLE,
        MonitoringState.FAILED
    }),

    MonitoringState.FAILED: frozenset({
        MonitoringState.IDLE
    })
}


class MonitoringStateManager:
    """Manage monitoring state safely across threads."""

    def __init__(self):

        self._state = MonitoringState.IDLE
        self._lock = Lock()

    @property
    def state(self):

        with self._lock:
            return self._state

    def can_transition(self, target):

        if not isinstance(target, MonitoringState):
            return False

        with self._lock:

            return target in ALLOWED_TRANSITIONS[
                self._state
            ]

    def transition(self, target):

        if not isinstance(target, MonitoringState):
            raise TypeError(
                "Target must be a MonitoringState."
            )

        with self._lock:

            previous = self._state

            if target not in ALLOWED_TRANSITIONS[previous]:

                raise InvalidStateTransition(
                    f"Cannot transition from "
                    f"{previous.value} to {target.value}."
                )

            self._state = target

            return previous, target

    def is_active(self):

        with self._lock:

            return self._state in {
                MonitoringState.STARTING,
                MonitoringState.RUNNING,
                MonitoringState.STOPPING
            }
