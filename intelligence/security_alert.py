"""Structured findings produced by live security rules."""

import math

from dataclasses import dataclass
from ipaddress import ip_address

from core.events import EventSeverity


@dataclass(frozen=True, slots=True)
class SecurityAlert:

    rule_id: str

    title: str

    severity: EventSeverity

    description: str

    observed_value: float

    threshold: float

    unit: str

    source: str = ""

    destination: str = ""

    def __post_init__(self):

        for value in (
            self.rule_id,
            self.title,
            self.description,
            self.unit
        ):

            if (
                not isinstance(value, str)
                or not value.strip()
            ):

                raise ValueError(
                    "Required alert information is missing."
                )

        if not isinstance(
            self.severity,
            EventSeverity
        ):

            raise TypeError("Invalid alert severity.")

        for value in (
            self.observed_value,
            self.threshold
        ):

            if (
                type(value) not in (int, float)
                or not math.isfinite(value)
                or value < 0
            ):

                raise ValueError(
                    "Invalid alert measurement."
                )

        if self.threshold <= 0:

            raise ValueError(
                "Threshold must be positive."
            )

        if self.observed_value < self.threshold:

            raise ValueError(
                "Observed value is below threshold."
            )

        for field_name in ("source", "destination"):

            value = getattr(self, field_name)

            if not isinstance(value, str):

                raise TypeError(
                    "Invalid endpoint address."
                )

            if value:

                object.__setattr__(
                    self,
                    field_name,
                    str(ip_address(value))
                )

    @property
    def fingerprint(self):

        return (
            self.rule_id,
            self.source,
            self.destination
        )

    def to_dict(self):

        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "description": self.description,
            "observed_value": self.observed_value,
            "threshold": self.threshold,
            "unit": self.unit,
            "source": self.source,
            "destination": self.destination,
            "assessment": "potentially_suspicious"
        }
