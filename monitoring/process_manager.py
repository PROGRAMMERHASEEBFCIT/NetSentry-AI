"""Managed subprocess lifecycle for NetSentry AI."""

import math
import subprocess

from threading import Lock
from time import monotonic


class ManagedProcess:
    """Manage one owned subprocess at a time."""

    def __init__(self):

        self._process = None
        self._lock = Lock()

        self._started_at = None
        self._finished_at = None

    def start(self, command):

        """Launch a subprocess without shell interpretation."""

        if not isinstance(command, (list, tuple)):
            raise TypeError(
                "Command must be a list or tuple."
            )

        if not command:
            raise ValueError("Command cannot be empty.")

        if any(
            not isinstance(argument, str)
            or not argument
            or "\x00" in argument
            for argument in command
        ):
            raise ValueError("Invalid command argument.")

        with self._lock:

            if (
                self._process is not None
                and self._process.poll() is None
            ):
                raise RuntimeError(
                    "A managed process is already running."
                )

            process = subprocess.Popen(
                list(command),
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True
            )

            self._process = process
            self._started_at = monotonic()
            self._finished_at = None

            return process.pid

    def _poll_locked(self):

        if self._process is None:
            return None

        return_code = self._process.poll()

        if (
            return_code is not None
            and self._finished_at is None
        ):
            self._finished_at = monotonic()

        return return_code

    def is_running(self):

        with self._lock:

            return (
                self._process is not None
                and self._poll_locked() is None
            )

    def poll(self):

        with self._lock:

            return self._poll_locked()

    def stop(self, timeout=5):

        """Terminate and reap the owned subprocess."""

        if (
            type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError(
                "Timeout must be a positive finite number."
            )

        with self._lock:

            if self._process is None:
                return None

            return_code = self._poll_locked()

            if return_code is not None:
                return return_code

            try:

                self._process.terminate()

                return_code = self._process.wait(
                    timeout=timeout
                )

            except subprocess.TimeoutExpired:

                self._process.kill()

                return_code = self._process.wait(
                    timeout=timeout
                )

            self._finished_at = monotonic()

            return return_code

    def statistics(self):

        """Return a consistent process status snapshot."""

        with self._lock:

            if self._process is None:

                return {
                    "pid": None,
                    "running": False,
                    "return_code": None,
                    "elapsed_seconds": 0.0
                }

            return_code = self._poll_locked()

            end_time = (
                self._finished_at
                if self._finished_at is not None
                else monotonic()
            )

            return {
                "pid": self._process.pid,
                "running": return_code is None,
                "return_code": return_code,
                "elapsed_seconds": round(
                    end_time - self._started_at,
                    4
                )
            }
