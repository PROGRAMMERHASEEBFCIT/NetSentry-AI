"""Statistics and diagnostics for EVE ingestion."""

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class EveReadError:
    """Diagnostic reference for a rejected record."""

    line_number: int

    reason: str


@dataclass(slots=True)
class EveReadStatistics:
    """Accounting information for one ingestion session."""

    total_lines: int = 0

    bytes_read: int = 0

    valid_events: int = 0

    malformed_events: int = 0

    blank_lines: int = 0

    completed: bool = False

    errors: list[EveReadError] = field(
        default_factory=list
    )

    def record_error(
        self,
        line_number,
        reason,
        max_samples
    ):

        self.malformed_events += 1

        if len(self.errors) < max_samples:

            self.errors.append(
                EveReadError(
                    line_number=line_number,
                    reason=reason
                )
            )
