"""Orchestrate continuous capture and background persistence."""

import os
import subprocess
import time
import math

from threading import Thread, Event, Lock

from core.event_queue import BoundedEventQueue

from database import monitoring_repository as repository

from monitoring.capture_config import CaptureConfig
from monitoring.capture_controller import ContinuousCaptureController
from monitoring.measurement_window import MeasurementWindowClock
from monitoring.processing_worker import ProcessingWorker
from monitoring.notification_reader import CaptureNotificationReader
from monitoring.security_result_handler import SecurityResultHandler
from intelligence.feature_extractor import FeatureExtractor
from intelligence.detection_config import DetectionConfig


class LiveMonitoringPipeline:

    def __init__(
        self,
        event_queue=None,
        detection_config=None
    ):

        self._events = (
            event_queue
            if event_queue is not None
            else BoundedEventQueue()
        )

        if not isinstance(self._events, BoundedEventQueue):
            raise TypeError("Invalid event queue.")

        if detection_config is not None and not isinstance(
            detection_config,
            DetectionConfig
        ):
            raise TypeError("Invalid detection configuration.")

        self._detection_config = detection_config

        self._stop_requested = Event()
        self._lock = Lock()

        self._used = False
        self._running = False

        self._run_id = None
        self._directory = None
        self._reader = None
        self._worker = None
        self._handler = None
        self._process = None

        self._last_error = None
        self._status = "idle"

    def request_stop(self):

        self._stop_requested.set()

    def run(self, config, duration_seconds=None):

        if not isinstance(config, CaptureConfig):
            raise TypeError("Invalid capture configuration.")

        if os.geteuid() == 0:
            raise RuntimeError("Root execution is prohibited.")

        if duration_seconds is not None:

            if (
                type(duration_seconds) not in (int, float)
                or not math.isfinite(duration_seconds)
                or duration_seconds <= 0
            ):
                raise ValueError("Invalid monitoring duration.")

        with self._lock:

            if self._used:
                raise RuntimeError(
                    "Create a new pipeline for each session."
                )

            self._used = True
            self._running = True
            self._status = "starting"

        controller = ContinuousCaptureController()

        reader_thread = None
        reader_errors = []
        reader_completed = Event()

        errors = []
        interrupted = None

        try:

            controller._validate_interface(
                config.interface
            )

            executable = controller._find_dumpcap()

            _, self._directory = (
                controller._create_session_directory()
            )

            command = controller._build_command(
                executable,
                config,
                self._directory
            )

            command.extend([
                "-b", "printname:stdout"
            ])

            self._run_id = repository.start_run(
                config.interface
            )

            run = repository.get_run(self._run_id)

            self._handler = SecurityResultHandler(
                self._run_id,
                self._events,
                detection_config=self._detection_config
            )

            self._worker = ProcessingWorker(
                on_result=self._handler,
                capacity=32,
                collector=FeatureExtractor()
            )

            clock = MeasurementWindowClock(
                run["started_at"],
                time.monotonic()
            )

            self._reader = CaptureNotificationReader(
                self._directory,
                clock,
                self._worker
            )

            self._worker.start()

            def read_notifications():

                try:

                    for line in self._process.stdout:

                        self._reader.handle_notification(
                            line,
                            observed_at=time.monotonic()
                        )

                except Exception as error:

                    reader_errors.append(str(error))

                finally:

                    reader_completed.set()

            diagnostics = (
                self._directory / "capture_stderr.txt"
            )

            fd = os.open(
                diagnostics,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600
            )

            with os.fdopen(fd, "w") as stderr:

                self._process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                    text=True,
                    bufsize=1,
                    shell=False,
                    close_fds=True
                )

                reader_thread = Thread(
                    target=read_notifications,
                    name="netsentry-live-reader",
                    daemon=False
                )

                reader_thread.start()

                started = time.monotonic()

                with self._lock:
                    self._status = "running"

                while True:

                    if reader_errors:
                        raise RuntimeError(reader_errors[0])

                    worker_stats = self._worker.statistics()

                    if worker_stats["failed"]:
                        raise RuntimeError(
                            worker_stats["last_error"]
                        )

                    if self._stop_requested.is_set():
                        break

                    if duration_seconds is not None:

                        if (
                            time.monotonic() - started
                            >= duration_seconds
                        ):
                            break

                    if self._process.poll() is not None:
                        raise RuntimeError(
                            "Capture exited unexpectedly."
                        )

                    if reader_completed.is_set():
                        raise RuntimeError(
                            "Notification stream closed unexpectedly."
                        )

                    self._stop_requested.wait(0.1)

        except BaseException as error:

            errors.append(
                f"{type(error).__name__}: {error}"
            )

            if not isinstance(error, Exception):
                interrupted = error

        finally:

            with self._lock:
                self._status = "stopping"

            if self._process is not None:

                if self._process.poll() is None:

                    self._process.terminate()

                    try:

                        self._process.wait(timeout=5)

                    except subprocess.TimeoutExpired:

                        errors.append(
                            "Capture required forced termination."
                        )

                        self._process.kill()
                        self._process.wait(timeout=5)

                if reader_thread is not None:

                    reader_thread.join(timeout=10)

                    if reader_thread.is_alive():

                        errors.append(
                            "Notification reader shutdown delayed."
                        )

                        reader_thread.join()

                if self._process.stdout is not None:
                    self._process.stdout.close()

                if self._process.returncode != 0:

                    errors.append(
                        "Capture returned a nonzero exit code."
                    )

            if self._worker is not None:

                if not self._worker.stop(timeout=60):

                    errors.append(
                        "Processing worker shutdown delayed."
                    )

                    while not self._worker.stop(timeout=35):
                        pass

                stats = self._worker.statistics()

                if stats["failed"] or stats["rejected"]:

                    errors.append(
                        "One or more processing jobs failed."
                    )

                if stats["submitted"] != stats["processed"]:

                    errors.append(
                        "Incomplete processing detected."
                    )

                if stats["processed"] == 0:

                    errors.append(
                        "No measurements were processed."
                    )

            errors.extend(reader_errors)

            if self._run_id is not None:

                try:

                    repository.finish_run(
                        self._run_id,
                        status="failed" if errors else "stopped",
                        error_message=(
                            "; ".join(errors)[:500]
                            if errors else None
                        )
                    )

                except Exception as error:

                    errors.append(
                        f"Database finalization failed: {error}"
                    )

            with self._lock:

                self._running = False

                self._status = (
                    "failed" if errors else "stopped"
                )

                self._last_error = (
                    "; ".join(errors)[:500]
                    if errors else None
                )

        if interrupted is not None:
            raise interrupted

        if errors:
            raise RuntimeError(self._last_error)

        return self.statistics()

    def drain_events(self, limit=100):

        return self._events.drain(limit)

    def statistics(self):

        with self._lock:

            return {
                "running": self._running,
                "status": self._status,
                "run_id": self._run_id,
                "last_error": self._last_error,
                "capture_directory": (
                    str(self._directory)
                    if self._directory is not None
                    else None
                ),
                "capture_active": (
                    self._process is not None
                    and self._process.poll() is None
                ),
                "notifications": (
                    self._reader.statistics()
                    if self._reader is not None
                    else None
                ),
                "worker": (
                    self._worker.statistics()
                    if self._worker is not None
                    else None
                ),
                "persistence": (
                    self._handler.statistics()
                    if self._handler is not None
                    else None
                ),
                "event_queue": self._events.statistics()
            }
