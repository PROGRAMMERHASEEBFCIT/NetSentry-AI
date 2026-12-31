"""Structured metadata for completed IDS evidence imports."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class IDSExecution:
    """Metadata and accounting for a completed IDS import."""

    evidence_id: str

    evidence_hash: str

    engine: str

    engine_version: str

    started_at: str

    completed_at: str

    evidence_bytes: int

    total_lines: int

    total_events: int

    malformed_events: int

    blank_lines: int

    candidate_alerts: int

    normalized_alerts: int

    rejected_alerts: int

    duplicate_alerts: int

    total_alerts: int
