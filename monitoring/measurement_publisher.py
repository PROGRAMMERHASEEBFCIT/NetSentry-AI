"""Persist traffic measurements and publish internal events."""

from core.events import (
    NetworkEvent,
    EventType
)

from core.event_queue import BoundedEventQueue

from core.time_utils import (
    normalize_timestamp,
    format_timestamp
)

from database import monitoring_repository

from monitoring.traffic_metrics import TrafficMetrics


class MeasurementPublisher:

    def __init__(self, event_queue):

        if not isinstance(
            event_queue,
            BoundedEventQueue
        ):

            raise TypeError(
                "Expected a BoundedEventQueue."
            )

        self._events = event_queue

    def publish(
        self,
        run_id,
        window_start,
        window_end,
        metrics
    ):

        if type(run_id) is not int or run_id <= 0:

            raise ValueError(
                "Invalid monitoring run ID."
            )

        if not isinstance(metrics, TrafficMetrics):

            raise TypeError(
                "Expected a TrafficMetrics object."
            )

        start = normalize_timestamp(window_start)
        end = normalize_timestamp(window_end)

        duration = (end - start).total_seconds()

        if duration <= 0:

            raise ValueError(
                "Measurement window must be positive."
            )

        if abs(
            duration - metrics.duration_seconds
        ) > 0.000001:

            raise ValueError(
                "Measurement duration does not match "
                "the supplied time window."
            )

        start_text = format_timestamp(start)
        end_text = format_timestamp(end)

        event = NetworkEvent.create(
            event_type=EventType.TRAFFIC_METRIC,
            source="measurement_publisher",
            run_id=run_id,
            payload={
                "window_start": start_text,
                "window_end": end_text,
                **metrics.to_dict()
            }
        )

        metric_id = monitoring_repository.record_metric(
            run_id=run_id,
            window_start=start_text,
            window_end=end_text,
            packet_count=metrics.packet_count,
            byte_count=metrics.byte_count
        )

        accepted = self._events.publish(event)

        return {
            "run_id": run_id,
            "metric_id": metric_id,
            "persisted": True,
            "event_published": accepted,
            "event_id": event.event_id
        }
