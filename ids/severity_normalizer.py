"""Normalize Suricata severity into NetSentry severity."""

from ids.alert_model import AlertSeverity

from ids.alert_validators import AlertValidationError


SEVERITY_MAP = {

    1: AlertSeverity.HIGH,

    2: AlertSeverity.MEDIUM,

    3: AlertSeverity.LOW,

    4: AlertSeverity.INFORMATIONAL
}


def normalize_severity(value):

    if value is None:

        return AlertSeverity.UNCLASSIFIED

    if type(value) is not int:

        raise AlertValidationError(
            "Severity must be an integer"
        )

    if not 0 <= value <= 2**32 - 1:

        raise AlertValidationError(
            "Severity outside valid range"
        )

    return SEVERITY_MAP.get(
        value,
        AlertSeverity.UNCLASSIFIED
    )
