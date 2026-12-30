"""Structured security alert model for IDS intelligence."""

from dataclasses import dataclass, asdict
from datetime import datetime
from enum import StrEnum


class AlertSeverity(StrEnum):
    """Standardized security severity levels."""

    CRITICAL = "critical"

    HIGH = "high"

    MEDIUM = "medium"

    LOW = "low"

    INFORMATIONAL = "informational"

    UNCLASSIFIED = "unclassified"


@dataclass(frozen=True, slots=True)
class IDSAlert:
    """Normalized IDS evidence with source references."""

    engine: str

    signature_id: int

    signature_revision: int | None

    signature: str

    category: str | None

    severity: AlertSeverity

    original_severity: int | None

    timestamp: datetime

    source_ip: str | None

    destination_ip: str | None

    source_port: int | None

    destination_port: int | None

    protocol: str | None

    application_protocol: str | None

    flow_id: str | None

    packet_number: int | None

    action: str | None

    evidence_id: str

    line_number: int

    def to_dict(self):
        """Convert structured evidence into serializable data."""

        result = asdict(self)

        result["severity"] = self.severity.value

        result["timestamp"] = self.timestamp.isoformat()

        return result
