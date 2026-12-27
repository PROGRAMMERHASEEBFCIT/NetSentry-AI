"""Persist security findings and publish internal alert events."""

from core.events import NetworkEvent, EventType

from core.event_queue import BoundedEventQueue

from core.time_utils import (
    normalize_timestamp,
    format_timestamp
)

from database import alert_repository

from intelligence.security_alert import SecurityAlert


class AlertPublisher:

    def __init__(self, event_queue):

        if not isinstance(
            event_queue,
            BoundedEventQueue
        ):

            raise TypeError("Invalid event queue.")

        self._events = event_queue

    def publish(
        self,
        run_id,
        window_start,
        window_end,
        alert
    ):

        if type(run_id) is not int or run_id <= 0:

            raise ValueError("Invalid monitoring run ID.")

        if not isinstance(alert, SecurityAlert):

            raise TypeError("Invalid security alert.")

        start = normalize_timestamp(window_start)

        end = normalize_timestamp(window_end)

        if end <= start:

            raise ValueError("Invalid alert window.")

        start_text = format_timestamp(start)

        end_text = format_timestamp(end)

        alert_id = alert_repository.record_alert(
            run_id=run_id,
            window_start=start_text,
            window_end=end_text,
            alert=alert
        )

        event = NetworkEvent.create(
            event_type=EventType.SECURITY_ALERT,
            source="alert_publisher",
            severity=alert.severity,
            run_id=run_id,
            payload={
                "alert_id": alert_id,
                "window_start": start_text,
                "window_end": end_text,
                **alert.to_dict()
            }
        )

        accepted = self._events.publish(event)

        return {
            "alert_id": alert_id,
            "run_id": run_id,
            "persisted": True,
            "event_published": accepted,
            "event_id": event.event_id
        }
