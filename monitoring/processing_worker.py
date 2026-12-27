"""Bounded background worker for capture analysis."""

import math

from queue import Queue, Empty, Full
from threading import Thread, Lock, Event, current_thread

from monitoring.processing_job import ProcessingJob
from monitoring.traffic_collector import TrafficCollector


class ProcessingWorker:

    def __init__(
        self,
        on_result,
        capacity=32,
        collector=None
    ):

        if type(capacity) is not int or capacity < 1:
            raise ValueError("Capacity must be positive.")

        if not callable(on_result):
            raise TypeError("Result handler must be callable.")

        self._queue = Queue(maxsize=capacity)

        self._collector = (
            collector
            if collector is not None
            else TrafficCollector()
        )

        self._on_result = on_result

        self._lock = Lock()
        self._closing = Event()

        self._thread = None

        self._submitted = 0
        self._processed = 0
        self._failed = 0
        self._rejected = 0
        self._last_sequence = 0
        self._last_error = None
        self._active = False

    def start(self):

        with self._lock:

            if self._thread is not None or self._closing.is_set():
                raise RuntimeError(
                    "Worker cannot be started again."
                )

            self._thread = Thread(
                target=self._run,
                name="netsentry-processing-worker",
                daemon=False
            )

            try:

                self._thread.start()

            except Exception:

                self._thread = None

                raise

    def submit(self, job):

        if not isinstance(job, ProcessingJob):
            raise TypeError("Invalid processing job.")

        with self._lock:

            if (
                self._thread is None
                or not self._thread.is_alive()
                or self._closing.is_set()
            ):
                raise RuntimeError(
                    "Worker is not accepting jobs."
                )

            if job.sequence <= self._last_sequence:

                self._rejected += 1
                return False

            try:

                self._queue.put_nowait(job)

            except Full:

                self._rejected += 1
                return False

            self._last_sequence = job.sequence
            self._submitted += 1

            return True

    def _run(self):

        while True:

            if (
                self._closing.is_set()
                and self._queue.empty()
            ):
                break

            try:

                job = self._queue.get(timeout=0.1)

            except Empty:

                continue

            with self._lock:

                self._active = True

            try:

                metrics = self._collector.analyze(
                    job.capture_path,
                    duration_seconds=(
                        job.window.duration_seconds
                    )
                )

                self._on_result(job, metrics)

                with self._lock:

                    self._processed += 1

            except Exception as error:

                with self._lock:

                    self._failed += 1

                    self._last_error = (
                        f"{type(error).__name__}: "
                        f"{str(error)[:300]}"
                    )

            finally:

                with self._lock:

                    self._active = False

                self._queue.task_done()

    def stop(self, timeout=35):

        if (
            type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("Invalid shutdown timeout.")

        with self._lock:

            thread = self._thread

            if thread is current_thread():

                raise RuntimeError(
                    "Worker cannot join its own thread."
                )

            self._closing.set()

        if thread is None:
            return True

        thread.join(timeout=timeout)

        return not thread.is_alive()

    def statistics(self):

        with self._lock:

            return {
                "running": (
                    self._thread is not None
                    and self._thread.is_alive()
                ),

                "accepting_jobs": (
                    self._thread is not None
                    and self._thread.is_alive()
                    and not self._closing.is_set()
                ),

                "capacity": self._queue.maxsize,
                "pending": self._queue.qsize(),
                "active": self._active,
                "submitted": self._submitted,
                "processed": self._processed,
                "failed": self._failed,
                "rejected": self._rejected,
                "last_sequence": self._last_sequence,
                "last_error": self._last_error
            }
