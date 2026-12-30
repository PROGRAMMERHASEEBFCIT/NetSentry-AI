"""Classification of Suricata EVE event records."""

from enum import StrEnum
from dataclasses import dataclass

from ids.eve_reader import EveRecord


class EventCategory(StrEnum):

    SECURITY_ALERT = "security_alert"

    PROTOCOL_ANOMALY = "protocol_anomaly"

    NETWORK_ACTIVITY = "network_activity"

    PROTOCOL_ACTIVITY = "protocol_activity"

    FILE_ACTIVITY = "file_activity"

    ENGINE_TELEMETRY = "engine_telemetry"

    UNKNOWN = "unknown"

    INVALID = "invalid"


@dataclass(frozen=True, slots=True)
class ClassifiedEvent:

    record: EveRecord

    event_type: str | None

    category: EventCategory


class EventClassifier:

    EVENT_CATEGORIES = {

        "alert": EventCategory.SECURITY_ALERT,

        "anomaly": EventCategory.PROTOCOL_ANOMALY,

        "flow": EventCategory.NETWORK_ACTIVITY,

        "netflow": EventCategory.NETWORK_ACTIVITY,

        "dns": EventCategory.PROTOCOL_ACTIVITY,

        "http": EventCategory.PROTOCOL_ACTIVITY,

        "http2": EventCategory.PROTOCOL_ACTIVITY,

        "tls": EventCategory.PROTOCOL_ACTIVITY,

        "ssh": EventCategory.PROTOCOL_ACTIVITY,

        "dhcp": EventCategory.PROTOCOL_ACTIVITY,

        "smtp": EventCategory.PROTOCOL_ACTIVITY,

        "ftp": EventCategory.PROTOCOL_ACTIVITY,

        "smb": EventCategory.PROTOCOL_ACTIVITY,

        "quic": EventCategory.PROTOCOL_ACTIVITY,

        "mqtt": EventCategory.PROTOCOL_ACTIVITY,

        "fileinfo": EventCategory.FILE_ACTIVITY,

        "stats": EventCategory.ENGINE_TELEMETRY
    }

    def classify(self, record):

        if not isinstance(record, EveRecord):

            raise TypeError(
                "Expected EveRecord"
            )

        event_type = record.event.get(
            "event_type"
        )

        if (
            not isinstance(event_type, str)
            or not event_type.strip()
        ):

            return ClassifiedEvent(
                record=record,
                event_type=None,
                category=EventCategory.INVALID
            )

        category = self.EVENT_CATEGORIES.get(
            event_type,
            EventCategory.UNKNOWN
        )

        return ClassifiedEvent(
            record=record,
            event_type=event_type,
            category=category
        )
