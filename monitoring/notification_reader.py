"""Convert completed capture notifications into processing jobs."""

import re

from pathlib import Path
from threading import Lock
from time import monotonic

from monitoring.processing_job import ProcessingJob
from monitoring.processing_worker import ProcessingWorker
from monitoring.measurement_window import MeasurementWindowClock


class CaptureNotificationReader:

    FILE_PATTERN = re.compile(
        r"capture_(\d+)_(\d{14})\.pcapng"
    )

    def __init__(
        self,
        directory,
        clock,
        worker
    ):

        directory = Path(directory)

        if directory.is_symlink():
            raise ValueError(
                "Capture directory cannot be a symbolic link."
            )

        self._directory = directory.resolve(strict=True)

        if not self._directory.is_dir():
            raise ValueError("Invalid capture directory.")

        if not isinstance(clock, MeasurementWindowClock):
            raise TypeError("Invalid measurement clock.")

        if not isinstance(worker, ProcessingWorker):
            raise TypeError("Invalid processing worker.")

        self._clock = clock
        self._worker = worker

        self._lock = Lock()

        self._received = 0
        self._submitted = 0
        self._failed = 0
        self._last_sequence = 0
        self._last_error = None

    def handle_notification(
        self,
        notification,
        observed_at=None
    ):

        if observed_at is None:
            observed_at = monotonic()

        with self._lock:

            self._received += 1

            try:

                if self._last_error is not None:
                    raise RuntimeError(
                        "Notification reader has already failed."
                    )

                if not isinstance(notification, str):
                    raise TypeError(
                        "Notification must be a string."
                    )

                path = Path(notification.strip())

                if not path.is_absolute():
                    raise ValueError(
                        "Capture path must be absolute."
                    )

                if path.is_symlink():
                    raise ValueError(
                        "Symbolic links are not accepted."
                    )

                path = path.resolve(strict=True)

                if path.parent != self._directory:
                    raise ValueError(
                        "Capture file is outside the session directory."
                    )

                if not path.is_file():
                    raise ValueError(
                        "Capture path is not a regular file."
                    )

                match = self.FILE_PATTERN.fullmatch(
                    path.name
                )

                if match is None:
                    raise ValueError(
                        "Invalid capture filename."
                    )

                sequence = int(match.group(1))

                expected = self._last_sequence + 1

                if sequence != expected:
                    raise ValueError(
                        f"Expected sequence {expected}, "
                        f"received {sequence}."
                    )

                window = self._clock.advance(
                    observed_at
                )

                job = ProcessingJob(
                    sequence=sequence,
                    capture_path=path,
                    window=window
                )

                if not self._worker.submit(job):
                    raise RuntimeError(
                        "Processing queue rejected capture."
                    )

                self._submitted += 1
                self._last_sequence = sequence

                return job

            except Exception as error:

                self._failed += 1

                if self._last_error is None:
                    self._last_error = (
                        f"{type(error).__name__}: "
                        f"{str(error)[:300]}"
                    )

                raise

    def statistics(self):

        with self._lock:

            return {
                "received": self._received,
                "submitted": self._submitted,
                "failed": self._failed,
                "last_sequence": self._last_sequence,
                "last_error": self._last_error
            }
