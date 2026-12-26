"""Persist background processing results."""

from threading import Lock

from core.event_queue import BoundedEventQueue
from core.time_utils import format_timestamp

from monitoring.processing_job import ProcessingJob
from monitoring.traffic_metrics import TrafficMetrics
from monitoring.measurement_publisher import MeasurementPublisher


class PersistentResultHandler:

    def __init__(self, run_id, event_queue):

        if type(run_id) is not int or run_id < 1:
            raise ValueError("Invalid monitoring run ID.")

        if not isinstance(event_queue, BoundedEventQueue):
            raise TypeError("Invalid event queue.")

        self._run_id = run_id

        self._publisher = MeasurementPublisher(
            event_queue
        )

        self._lock = Lock()

        self._persisted = 0
        self._published = 0
        self._event_rejections = 0

        self._total_packets = 0
        self._total_bytes = 0

        self._last_sequence = 0

    def __call__(self, job, metrics):

        if not isinstance(job, ProcessingJob):
            raise TypeError("Invalid processing job.")

        if not isinstance(metrics, TrafficMetrics):
            raise TypeError("Invalid traffic metrics.")

        with self._lock:

            if job.sequence <= self._last_sequence:

                raise ValueError(
                    "Duplicate or out-of-order result."
                )

            result = self._publisher.publish(
                run_id=self._run_id,
                window_start=format_timestamp(job.window.start),
                window_end=format_timestamp(job.window.end),
                metrics=metrics
            )

            self._persisted += 1

            self._total_packets += metrics.packet_count

            self._total_bytes += metrics.byte_count

            self._last_sequence = job.sequence

            if result["event_published"]:

                self._published += 1

            else:

                self._event_rejections += 1

            return result

    def statistics(self):

        with self._lock:

            return {
                "run_id": self._run_id,
                "persisted": self._persisted,
                "published": self._published,
                "event_rejections": self._event_rejections,
                "total_packets": self._total_packets,
                "total_bytes": self._total_bytes,
                "last_sequence": self._last_sequence,
                "timing_basis": "notification_observed"
            }
