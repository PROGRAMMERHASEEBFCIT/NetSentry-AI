"""Background worker for offline IDS analysis."""

from dataclasses import asdict
from uuid import uuid4

from PySide6.QtCore import QThread, Signal

from ids.suricata_runner import SuricataRunner
from ids.persistence_pipeline import IDSPersistencePipeline

from database.ids_execution_repository import (
    DuplicateEvidenceError,
    EvidenceIdentityConflictError
)


class IDSWorker(QThread):

    progress_updated = Signal(str)
    analysis_completed = Signal(dict)
    error_occurred = Signal(str)

    def __init__(self, capture_path, parent=None):

        super().__init__(parent)

        self._capture_path = capture_path

    def run(self):

        try:

            self.progress_updated.emit(
                "Preparing IDS analysis..."
            )

            evidence_id = f"ids-{uuid4().hex}"

            runner = SuricataRunner()

            self.progress_updated.emit(
                "Running offline Suricata analysis..."
            )

            result = runner.analyze(
                self._capture_path
            )

            self.progress_updated.emit(
                "Processing and storing IDS evidence..."
            )

            pipeline = IDSPersistencePipeline()

            persisted = pipeline.persist(
                file_path=result.eve_path,
                evidence_id=evidence_id,
                engine_version=result.engine_version
            )

            response = asdict(persisted)

            response["engine_version"] = (
                result.engine_version
            )

            response["duration_seconds"] = (
                result.duration_seconds
            )

        except DuplicateEvidenceError:

            self.error_occurred.emit(
                "Identical IDS evidence has already "
                "been imported."
            )

        except EvidenceIdentityConflictError:

            self.error_occurred.emit(
                "Evidence identity conflict detected."
            )

        except Exception as error:

            self.error_occurred.emit(
                f"{type(error).__name__}: "
                f"{str(error)[:500]}"
            )

        else:

            self.progress_updated.emit(
                "IDS analysis completed successfully."
            )

            self.analysis_completed.emit(response)
