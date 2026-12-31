"""Transactional persistence of completed IDS evidence."""

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone

from database.db_manager import get_connection

from database.ids_execution_repository import (
    insert_execution
)

from database.ids_alert_repository import (
    insert_alert
)

from ids.eve_config import EveReaderConfig

from ids.ingestion_pipeline import IDSIngestionPipeline

from ids.execution_model import IDSExecution

from ids.evidence_snapshot import (
    create_evidence_snapshot
)


class IDSPersistenceError(RuntimeError):
    """IDS evidence persistence failed."""


@dataclass(frozen=True, slots=True)
class IDSPersistenceResult:

    execution_id: int

    evidence_id: str

    evidence_hash: str

    evidence_bytes: int

    total_events: int

    stored_alerts: int

    rejected_alerts: int

    duplicate_alerts: int


def utc_now():

    return datetime.now(
        timezone.utc
    ).isoformat(timespec="microseconds")


class IDSPersistencePipeline:
    """Import completed IDS evidence atomically."""

    def __init__(self, config=None):

        if config is None:

            config = EveReaderConfig()

        if not isinstance(config, EveReaderConfig):

            raise TypeError(
                "Expected EveReaderConfig."
            )

        self.config = config

    def persist(
        self,
        file_path,
        evidence_id,
        engine_version
    ):
        """Validate and persist one complete evidence import."""

        started_at = utc_now()

        with create_evidence_snapshot(
            file_path,
            max_bytes=self.config.max_file_bytes
        ) as snapshot:

            pipeline = IDSIngestionPipeline(
                self.config
            )

            alerts = list(
                pipeline.ingest(
                    snapshot.path,
                    evidence_id=evidence_id
                )
            )

            stats = pipeline.statistics

            reader = stats.reader_statistics

            if (
                not stats.completed
                or reader is None
                or not reader.completed
            ):

                raise IDSPersistenceError(
                    "Incomplete evidence ingestion."
                )

            if reader.bytes_read != snapshot.size_bytes:

                raise IDSPersistenceError(
                    "Evidence byte accounting mismatch."
                )

            if len(alerts) != stats.emitted_alerts:

                raise IDSPersistenceError(
                    "Alert accounting mismatch."
                )

            execution = IDSExecution(
                evidence_id=evidence_id,
                evidence_hash=snapshot.sha256,
                engine="suricata",
                engine_version=engine_version,
                started_at=started_at,
                completed_at=utc_now(),
                evidence_bytes=snapshot.size_bytes,
                total_lines=reader.total_lines,
                total_events=reader.valid_events,
                malformed_events=reader.malformed_events,
                blank_lines=reader.blank_lines,
                candidate_alerts=stats.candidate_alerts,
                normalized_alerts=stats.normalized_alerts,
                rejected_alerts=stats.rejected_alerts,
                duplicate_alerts=stats.duplicate_alerts,
                total_alerts=stats.emitted_alerts
            )

            with closing(get_connection()) as connection:

                try:

                    connection.execute(
                        "BEGIN IMMEDIATE"
                    )

                    execution_id = insert_execution(
                        connection,
                        execution
                    )

                    for alert in alerts:

                        insert_alert(
                            connection,
                            execution_id,
                            alert
                        )

                    stored_count = connection.execute(
                        """
                        SELECT COUNT(*)
                        FROM ids_alerts
                        WHERE execution_id = ?
                        """,
                        (execution_id,)
                    ).fetchone()[0]

                    if stored_count != execution.total_alerts:

                        raise IDSPersistenceError(
                            "Stored alert accounting mismatch."
                        )

                    connection.commit()

                except BaseException:

                    connection.rollback()

                    raise

            return IDSPersistenceResult(
                execution_id=execution_id,
                evidence_id=evidence_id,
                evidence_hash=snapshot.sha256,
                evidence_bytes=snapshot.size_bytes,
                total_events=reader.valid_events,
                stored_alerts=stored_count,
                rejected_alerts=stats.rejected_alerts,
                duplicate_alerts=stats.duplicate_alerts
            )
