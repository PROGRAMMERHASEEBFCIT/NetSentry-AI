"""Shared timestamp utilities for NetSentry AI."""

from datetime import datetime, timezone
from time import monotonic


def utc_now():
    """Return a standardized current UTC timestamp."""

    return datetime.now(timezone.utc).isoformat(
        timespec="microseconds"
    )


def normalize_timestamp(value):
    """Parse a timezone-aware timestamp into UTC."""

    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string.")

    timestamp = datetime.fromisoformat(value)

    if timestamp.tzinfo is None:
        raise ValueError(
            "Timestamp must include a timezone."
        )

    return timestamp.astimezone(timezone.utc)


def format_timestamp(value):
    """Convert a timezone-aware datetime to standard UTC."""

    if not isinstance(value, datetime):
        raise ValueError("Expected a datetime object.")

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(
            "Timestamp must include a timezone."
        )

    return value.astimezone(timezone.utc).isoformat(
        timespec="microseconds"
    )


def monotonic_now():
    """Return a monotonic clock reading in seconds."""

    return monotonic()
