"""Resource configuration for EVE JSON ingestion."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class EveReaderConfig:
    """Immutable limits for structured event ingestion."""

    max_file_bytes: int = 64 * 1024 * 1024

    max_line_bytes: int = 1024 * 1024

    max_events: int = 100_000

    max_error_samples: int = 100

    def __post_init__(self):

        limits = {
            "max_file_bytes": (
                1,
                1024 * 1024 * 1024
            ),

            "max_line_bytes": (
                1,
                16 * 1024 * 1024
            ),

            "max_events": (
                1,
                1_000_000
            ),

            "max_error_samples": (
                0,
                1000
            )
        }

        for name, bounds in limits.items():

            value = getattr(self, name)

            minimum, maximum = bounds

            if type(value) is not int:

                raise TypeError(
                    f"{name} must be an integer"
                )

            if not minimum <= value <= maximum:

                raise ValueError(
                    f"{name} must be between "
                    f"{minimum} and {maximum}"
                )

        if self.max_line_bytes > self.max_file_bytes:

            raise ValueError(
                "Line limit cannot exceed file limit"
            )
