"""Standard internal event models for NetSentry AI."""

import json

from dataclasses import dataclass, field
from enum import Enum
from uuid import uuid4

from core.time_utils import (
    utc_now,
    normalize_timestamp,
    format_timestamp
)


class EventType(str, Enum):

    TRAFFIC_METRIC = "traffic_metric"
    SECURITY_ALERT = "security_alert"
    STATE_CHANGED = "state_changed"
    SYSTEM_ERROR = "system_error"
    PACKET_LOSS = "packet_loss"
    DEVICE_DISCOVERED = "device_discovered"
    ANOMALY_DETECTED = "anomaly_detected"
    IDS_ALERT = "ids_alert"
    INCIDENT_CREATED = "incident_created"


class EventSeverity(str, Enum):

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class NetworkEvent:
    """Immutable internal event envelope."""

    event_type: EventType
    source: str

    severity: EventSeverity = (
        EventSeverity.INFORMATIONAL
    )

    run_id: int | None = None

    event_id: str = field(
        default_factory=lambda: str(uuid4())
    )

    timestamp: str = field(
        default_factory=utc_now
    )

    payload_json: str = "{}"

    def __post_init__(self):

        if not isinstance(
            self.event_type, EventType
        ):
            raise TypeError("Invalid event type.")

        if not isinstance(
            self.severity, EventSeverity
        ):
            raise TypeError("Invalid event severity.")

        if (
            not isinstance(self.source, str)
            or not self.source.strip()
        ):
            raise ValueError("Event source is required.")

        if self.run_id is not None:

            if (
                type(self.run_id) is not int
                or self.run_id <= 0
            ):
                raise ValueError("Invalid run ID.")

        if (
            not isinstance(self.event_id, str)
            or not self.event_id.strip()
        ):
            raise ValueError("Event ID is required.")

        normalized = format_timestamp(
            normalize_timestamp(self.timestamp)
        )

        object.__setattr__(
            self, "timestamp", normalized
        )

        payload = json.loads(self.payload_json)

        if not isinstance(payload, dict):
            raise ValueError(
                "Event payload must be an object."
            )

        canonical = json.dumps(
            payload,
            allow_nan=False,
            sort_keys=True
        )

        object.__setattr__(
            self, "payload_json", canonical
        )

    @property
    def payload(self):
        """Return an independent copy of event data."""

        return json.loads(self.payload_json)

    @classmethod
    def create(
        cls,
        event_type,
        source,
        payload=None,
        severity=EventSeverity.INFORMATIONAL,
        run_id=None
    ):

        if payload is None:
            payload = {}

        if not isinstance(payload, dict):
            raise TypeError(
                "Payload must be a dictionary."
            )

        return cls(
            event_type=event_type,
            source=source,
            severity=severity,
            run_id=run_id,
            payload_json=json.dumps(
                payload,
                allow_nan=False
            )
        )

    def to_dict(self):
        """Convert event into serializable data."""

        return {
            "event_id": self.event_id,
            "event_type": self.event_type.value,
            "source": self.source,
            "severity": self.severity.value,
            "timestamp": self.timestamp,
            "run_id": self.run_id,
            "payload": self.payload
        }
