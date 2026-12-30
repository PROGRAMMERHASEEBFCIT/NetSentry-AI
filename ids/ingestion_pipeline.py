"""Unified streaming pipeline for Suricata IDS evidence."""

from collections import Counter
from dataclasses import dataclass, field

from ids.eve_config import EveReaderConfig
from ids.eve_reader import EveReader
from ids.eve_statistics import EveReadStatistics

from ids.event_classifier import (
    EventClassifier,
    EventCategory
)

from ids.alert_normalizer import AlertNormalizer

from ids.alert_validators import (
    AlertValidationError,
    normalize_text
)

from ids.alert_deduplicator import AlertDeduplicator


@dataclass(frozen=True, slots=True)
class AlertRejection:

    line_number: int

    reason: str


@dataclass(slots=True)
class IDSIngestionStatistics:

    categories: Counter = field(
        default_factory=Counter
    )

    candidate_alerts: int = 0

    normalized_alerts: int = 0

    rejected_alerts: int = 0

    duplicate_alerts: int = 0

    emitted_alerts: int = 0

    completed: bool = False

    errors: list[AlertRejection] = field(
        default_factory=list
    )

    reader_statistics: EveReadStatistics | None = None


class IDSIngestionPipeline:
    """Classify, normalize and deduplicate EVE evidence."""

    def __init__(self, config=None):

        self.config = (
            config
            if config is not None
            else EveReaderConfig()
        )

        if not isinstance(
            self.config,
            EveReaderConfig
        ):

            raise TypeError(
                "Expected EveReaderConfig"
            )

        self.statistics = IDSIngestionStatistics()

        self._active = False

    def ingest(self, file_path, evidence_id):

        if self._active:

            raise RuntimeError(
                "Ingestion pipeline already active"
            )

        evidence_id = normalize_text(
            evidence_id,
            "evidence_id",
            max_length=256,
            required=True
        )

        self._active = True

        self.statistics = IDSIngestionStatistics()

        stats = self.statistics

        reader = EveReader(self.config)

        classifier = EventClassifier()

        normalizer = AlertNormalizer()

        deduplicator = AlertDeduplicator(
            max_entries=self.config.max_events
        )

        stream = reader.read(file_path)

        try:

            for record in stream:

                classified = classifier.classify(
                    record
                )

                stats.categories[
                    classified.category.value
                ] += 1

                if (
                    classified.category
                    != EventCategory.SECURITY_ALERT
                ):

                    continue

                stats.candidate_alerts += 1

                try:

                    alert = normalizer.normalize(
                        record,
                        evidence_id
                    )

                except AlertValidationError as error:

                    stats.rejected_alerts += 1

                    if (
                        len(stats.errors)
                        < self.config.max_error_samples
                    ):

                        stats.errors.append(
                            AlertRejection(
                                line_number=record.line_number,
                                reason=str(error)
                            )
                        )

                    continue

                stats.normalized_alerts += 1

                if deduplicator.is_duplicate(alert):

                    stats.duplicate_alerts += 1

                    continue

                stats.emitted_alerts += 1

                yield alert

            stats.completed = (
                reader.statistics.completed
            )

        finally:

            stream.close()

            stats.reader_statistics = (
                reader.statistics
            )

            self._active = False
