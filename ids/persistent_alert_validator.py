"""Validation boundary for persistent IDS alert storage."""

from datetime import datetime, timezone

from ids.alert_model import IDSAlert, AlertSeverity

from ids.alert_validators import (
    normalize_ip,
    normalize_port,
    normalize_integer,
    normalize_text,
    normalize_flow_id
)


class PersistentAlertValidationError(ValueError):
    """Invalid structured alert for persistent storage."""


def validate_persistent_alert(alert):
    """Validate an IDSAlert before database insertion."""

    if not isinstance(alert, IDSAlert):
        raise PersistentAlertValidationError(
            "Expected IDSAlert instance."
        )

    if alert.engine != "suricata":
        raise PersistentAlertValidationError(
            "Unsupported IDS engine."
        )

    if not isinstance(alert.severity, AlertSeverity):
        raise PersistentAlertValidationError(
            "Invalid standardized severity."
        )

    if not isinstance(alert.timestamp, datetime):
        raise PersistentAlertValidationError(
            "Invalid alert timestamp."
        )

    if alert.timestamp.utcoffset() is None:
        raise PersistentAlertValidationError(
            "Alert timestamp requires timezone information."
        )

    alert.timestamp.astimezone(timezone.utc)

    for field_name, minimum, maximum, required in (
        ("signature_id", 1, 2**32 - 1, True),
        ("signature_revision", 0, 2**32 - 1, False),
        ("original_severity", 0, 2**32 - 1, False),
        ("packet_number", 1, 2**63 - 1, False),
        ("line_number", 1, 2**63 - 1, True)
    ):

        value = getattr(alert, field_name)

        normalize_integer(
            value,
            field_name,
            minimum=minimum,
            maximum=maximum,
            required=required
        )

    for field_name, maximum, required in (
        ("signature", 2048, True),
        ("category", 512, False),
        ("protocol", 32, False),
        ("application_protocol", 64, False),
        ("action", 64, False),
        ("evidence_id", 256, True)
    ):

        value = getattr(alert, field_name)

        normalized = normalize_text(
            value,
            field_name,
            max_length=maximum,
            required=required
        )

        if normalized != value:
            raise PersistentAlertValidationError(
                f"Noncanonical {field_name}."
            )

    for field_name in (
        "source_ip",
        "destination_ip"
    ):

        value = getattr(alert, field_name)

        if normalize_ip(value) != value:
            raise PersistentAlertValidationError(
                f"Noncanonical {field_name}."
            )

    normalize_port(alert.source_port)

    normalize_port(alert.destination_port)

    if alert.flow_id is not None:

        if (
            not isinstance(alert.flow_id, str)
            or not 1 <= len(alert.flow_id) <= 20
            or not alert.flow_id.isascii()
            or not alert.flow_id.isdigit()
        ):

            raise PersistentAlertValidationError(
                "Invalid flow identifier."
            )

        if normalize_flow_id(
            int(alert.flow_id)
        ) != alert.flow_id:

            raise PersistentAlertValidationError(
                "Noncanonical flow identifier."
            )

    return alert
