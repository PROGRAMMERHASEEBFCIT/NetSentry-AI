"""Normalize IDS event timestamps into UTC."""

from datetime import datetime, timezone

from ids.alert_validators import AlertValidationError


def normalize_timestamp(value):

    if not isinstance(value, str):

        raise AlertValidationError(
            "Timestamp must be a string"
        )

    if not value.strip():

        raise AlertValidationError(
            "Timestamp is required"
        )

    if len(value) > 128:

        raise AlertValidationError(
            "Timestamp exceeds length limit"
        )

    try:

        timestamp = datetime.fromisoformat(
            value.strip()
        )

        if timestamp.utcoffset() is None:

            raise AlertValidationError(
                "Timestamp must include timezone"
            )

        return timestamp.astimezone(
            timezone.utc
        )

    except (ValueError, OverflowError) as error:

        raise AlertValidationError(
            "Invalid or timezone-less timestamp"
        ) from error
