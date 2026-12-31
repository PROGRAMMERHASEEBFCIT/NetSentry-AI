"""Defensive validation for IDS execution metadata."""

import re

from datetime import datetime, timezone

from ids.execution_model import IDSExecution


class ExecutionValidationError(ValueError):
    """Invalid IDS execution metadata."""


def validate_timestamp(value, field_name):

    if not isinstance(value, str):
        raise ExecutionValidationError(
            f"{field_name} must be a timestamp string."
        )

    try:
        parsed = datetime.fromisoformat(value)

        if parsed.utcoffset() is None:
            raise ValueError("Timezone required.")

        canonical = parsed.astimezone(
            timezone.utc
        ).isoformat(timespec="microseconds")

        if value != canonical:
            raise ValueError(
                "Canonical UTC timestamp required."
            )

        return parsed

    except (ValueError, OverflowError) as error:

        raise ExecutionValidationError(
            f"Invalid {field_name}."
        ) from error


def validate_execution(execution):
    """Validate completed IDS execution metadata."""

    if not isinstance(execution, IDSExecution):

        raise ExecutionValidationError(
            "Expected IDSExecution instance."
        )

    for field_name, maximum in (
        ("evidence_id", 256),
        ("engine_version", 64)
    ):

        value = getattr(execution, field_name)

        if (
            not isinstance(value, str)
            or not 1 <= len(value) <= maximum
            or value != value.strip()
            or any(
                ord(character) < 32
                or ord(character) == 127
                or 0xD800 <= ord(character) <= 0xDFFF
                for character in value
            )
        ):

            raise ExecutionValidationError(
                f"Invalid {field_name}."
            )

    if execution.engine != "suricata":

        raise ExecutionValidationError(
            "Unsupported IDS engine."
        )

    if (
        not isinstance(execution.evidence_hash, str)
        or re.fullmatch(
            r"[0-9a-f]{64}",
            execution.evidence_hash
        ) is None
    ):

        raise ExecutionValidationError(
            "Invalid evidence SHA-256 fingerprint."
        )

    started = validate_timestamp(
        execution.started_at,
        "started_at"
    )

    completed = validate_timestamp(
        execution.completed_at,
        "completed_at"
    )

    if completed < started:

        raise ExecutionValidationError(
            "Completion precedes start time."
        )

    counters = (
        "evidence_bytes",
        "total_lines",
        "total_events",
        "malformed_events",
        "blank_lines",
        "candidate_alerts",
        "normalized_alerts",
        "rejected_alerts",
        "duplicate_alerts",
        "total_alerts"
    )

    for field_name in counters:

        value = getattr(execution, field_name)

        if (
            type(value) is not int
            or not 0 <= value <= 2**63 - 1
        ):

            raise ExecutionValidationError(
                f"Invalid {field_name}."
            )

    if execution.total_lines != (
        execution.total_events
        + execution.malformed_events
        + execution.blank_lines
    ):

        raise ExecutionValidationError(
            "Physical line accounting mismatch."
        )

    if execution.candidate_alerts > execution.total_events:

        raise ExecutionValidationError(
            "Candidate alerts exceed total events."
        )

    if execution.candidate_alerts != (
        execution.normalized_alerts
        + execution.rejected_alerts
    ):

        raise ExecutionValidationError(
            "Candidate alert accounting mismatch."
        )

    if execution.normalized_alerts != (
        execution.total_alerts
        + execution.duplicate_alerts
    ):

        raise ExecutionValidationError(
            "Normalized alert accounting mismatch."
        )

    return execution
