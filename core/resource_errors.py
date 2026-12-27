"""Explicit exceptions for resource protection failures."""

import math


class ResourceLimitExceeded(RuntimeError):

    """An analysis operation exceeded a configured limit."""

    def __init__(self, resource, limit, observed):

        if not isinstance(resource, str) or not resource.strip():

            raise ValueError(
                "Resource name must be a non-empty string."
            )

        for name, value in (
            ("limit", limit),
            ("observed", observed)
        ):

            if (
                type(value) not in (int, float)
                or not math.isfinite(value)
                or value < 0
            ):

                raise ValueError(
                    f"{name} must be finite and non-negative."
                )

        if limit <= 0 or observed <= limit:

            raise ValueError(
                "Observed usage must exceed a positive limit."
            )

        self.resource = resource

        self.limit = limit

        self.observed = observed

        super().__init__(
            f"Resource limit exceeded: {resource}; "
            f"limit={limit}; observed={observed}"
        )

    def to_dict(self):

        return {
            "error_type": type(self).__name__,
            "resource": self.resource,
            "limit": self.limit,
            "observed": self.observed
        }


class AnalysisTimeoutError(TimeoutError):

    """Packet analysis exceeded its permitted duration."""


class SubprocessCleanupError(RuntimeError):

    """An owned analysis subprocess could not be cleaned up."""
