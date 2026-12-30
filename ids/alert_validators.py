"""Validation helpers for normalized IDS evidence."""

from ipaddress import ip_address


class AlertValidationError(ValueError):
    """Raised when alert evidence contains invalid fields."""


def normalize_ip(value):

    if value is None:

        return None

    if not isinstance(value, str):

        raise AlertValidationError(
            "IP address must be a string"
        )

    value = value.strip()

    if not value or "%" in value:

        raise AlertValidationError(
            "Invalid IP address"
        )

    try:

        return str(ip_address(value))

    except ValueError as error:

        raise AlertValidationError(
            "Invalid IP address"
        ) from error


def normalize_port(value):

    if value is None:

        return None

    if type(value) is not int:

        raise AlertValidationError(
            "Port must be an integer"
        )

    if not 0 <= value <= 65535:

        raise AlertValidationError(
            "Port outside valid range"
        )

    return value


def normalize_flow_id(value):

    if value is None:

        return None

    if type(value) is not int:

        raise AlertValidationError(
            "Flow identifier must be an integer"
        )

    if not 0 <= value <= 2**64 - 1:

        raise AlertValidationError(
            "Flow identifier outside valid range"
        )

    return str(value)


def normalize_integer(
    value,
    field_name,
    minimum=0,
    maximum=2**63 - 1,
    required=False
):

    if value is None:

        if required:

            raise AlertValidationError(
                f"{field_name} is required"
            )

        return None

    if type(value) is not int:

        raise AlertValidationError(
            f"{field_name} must be an integer"
        )

    if not minimum <= value <= maximum:

        raise AlertValidationError(
            f"{field_name} outside valid range"
        )

    return value


def normalize_text(
    value,
    field_name,
    max_length=1024,
    required=False
):

    if value is None:

        if required:

            raise AlertValidationError(
                f"{field_name} is required"
            )

        return None

    if not isinstance(value, str):

        raise AlertValidationError(
            f"{field_name} must be a string"
        )

    value = value.strip()

    if not value:

        if required:

            raise AlertValidationError(
                f"{field_name} cannot be empty"
            )

        return None

    if len(value) > max_length:

        raise AlertValidationError(
            f"{field_name} exceeds length limit"
        )

    if any(
        ord(character) < 32
        or ord(character) == 127
        or 0xD800 <= ord(character) <= 0xDFFF
        for character in value
    ):

        raise AlertValidationError(
            f"{field_name} contains control characters"
        )

    return value
