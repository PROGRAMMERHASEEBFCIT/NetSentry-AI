"""Automated regression tests for the IDS background worker."""

import unittest

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from PySide6.QtCore import QEventLoop, QTimer, QThread
from PySide6.QtWidgets import QApplication

from frontend.workers.ids_worker import IDSWorker

from ids.persistence_pipeline import IDSPersistenceResult
from ids.suricata_runner import SuricataExecutionError

from database.ids_execution_repository import (
    DuplicateEvidenceError,
    EvidenceIdentityConflictError
)


class IDSWorkerTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):

        self.worker = IDSWorker("controlled_test.pcap")

        self.progress = []
        self.results = []
        self.errors = []
        self.thread_checks = []

        self.worker.progress_updated.connect(
            self.progress.append
        )

        self.worker.analysis_completed.connect(
            self.results.append
        )

        self.worker.error_occurred.connect(
            self.errors.append
        )

        self.runner_patch = patch(
            "frontend.workers.ids_worker.SuricataRunner"
        )

        self.pipeline_patch = patch(
            "frontend.workers.ids_worker.IDSPersistencePipeline"
        )

        self.runner = self.runner_patch.start()
        self.addCleanup(self.runner_patch.stop)

        self.pipeline = self.pipeline_patch.start()
        self.addCleanup(self.pipeline_patch.stop)

        self.runner.return_value.analyze.side_effect = (
            self.simulate_analysis
        )

        self.pipeline.return_value.persist.side_effect = (
            self.simulate_persistence
        )

    def tearDown(self):

        self.assertTrue(self.worker.wait(5000))

        self.worker.deleteLater()

        self.app.processEvents()

    def simulate_analysis(self, capture_path):

        self.thread_checks.append(
            QThread.currentThread() != self.app.thread()
        )

        return SimpleNamespace(
            eve_path=Path("test_eve.json"),
            engine_version="8.0.3",
            duration_seconds=0.5
        )

    def simulate_persistence(
        self,
        file_path,
        evidence_id,
        engine_version
    ):

        self.thread_checks.append(
            QThread.currentThread() != self.app.thread()
        )

        return IDSPersistenceResult(
            execution_id=1,
            evidence_id=evidence_id,
            evidence_hash="a" * 64,
            evidence_bytes=14078,
            total_events=12,
            stored_alerts=5,
            rejected_alerts=0,
            duplicate_alerts=0
        )

    def execute_worker(self):

        loop = QEventLoop()

        self.worker.finished.connect(loop.quit)

        timer = QTimer()
        timer.setSingleShot(True)
        timer.timeout.connect(loop.quit)

        timer.start(5000)

        self.worker.start()

        loop.exec()

        timer.stop()

        self.assertTrue(self.worker.wait(5000))

        self.app.processEvents()

    def test_01_initial_state(self):

        self.assertIsInstance(self.worker, QThread)
        self.assertFalse(self.worker.isRunning())

    def test_02_background_execution(self):

        self.execute_worker()

        self.assertEqual(
            self.thread_checks,
            [True, True]
        )

    def test_03_runner_invocation(self):

        self.execute_worker()

        self.runner.return_value.analyze.assert_called_once_with(
            "controlled_test.pcap"
        )

    def test_04_persistence_invocation(self):

        self.execute_worker()

        persist = self.pipeline.return_value.persist

        persist.assert_called_once()

        arguments = persist.call_args.kwargs

        self.assertEqual(
            arguments["file_path"],
            Path("test_eve.json")
        )

        self.assertEqual(
            arguments["engine_version"],
            "8.0.3"
        )

    def test_05_evidence_identifier(self):

        self.execute_worker()

        evidence_id = self.results[0]["evidence_id"]

        self.assertTrue(evidence_id.startswith("ids-"))
        self.assertEqual(len(evidence_id), 36)

        int(evidence_id[4:], 16)

    def test_06_progress_signals(self):

        self.execute_worker()

        self.assertEqual(
            self.progress,
            [
                "Preparing IDS analysis...",
                "Running offline Suricata analysis...",
                "Processing and storing IDS evidence...",
                "IDS analysis completed successfully."
            ]
        )

    def test_07_success_signal(self):

        self.execute_worker()

        self.assertEqual(len(self.results), 1)
        self.assertFalse(self.errors)

    def test_08_execution_identifier(self):

        self.execute_worker()

        self.assertEqual(
            self.results[0]["execution_id"],
            1
        )

    def test_09_alert_accounting(self):

        self.execute_worker()

        result = self.results[0]

        self.assertEqual(result["stored_alerts"], 5)
        self.assertEqual(result["rejected_alerts"], 0)
        self.assertEqual(result["duplicate_alerts"], 0)

    def test_10_engine_metadata(self):

        self.execute_worker()

        result = self.results[0]

        self.assertEqual(
            result["engine_version"],
            "8.0.3"
        )

        self.assertEqual(
            result["duration_seconds"],
            0.5
        )

    def test_11_thread_completion(self):

        self.execute_worker()

        self.assertFalse(self.worker.isRunning())

    def test_12_suricata_failure(self):

        self.runner.return_value.analyze.side_effect = (
            SuricataExecutionError("Controlled failure")
        )

        self.execute_worker()

        self.assertEqual(len(self.errors), 1)
        self.assertIn("Controlled failure", self.errors[0])
        self.assertFalse(self.results)

        self.pipeline.assert_not_called()

    def test_13_duplicate_evidence(self):

        self.pipeline.return_value.persist.side_effect = (
            DuplicateEvidenceError("Duplicate")
        )

        self.execute_worker()

        self.assertEqual(len(self.errors), 1)
        self.assertIn("already been imported", self.errors[0])
        self.assertFalse(self.results)

    def test_14_identity_conflict(self):

        self.pipeline.return_value.persist.side_effect = (
            EvidenceIdentityConflictError("Conflict")
        )

        self.execute_worker()

        self.assertEqual(len(self.errors), 1)
        self.assertIn("identity conflict", self.errors[0])
        self.assertFalse(self.results)

    def test_15_persistence_failure(self):

        self.pipeline.return_value.persist.side_effect = (
            RuntimeError("Controlled database failure")
        )

        self.execute_worker()

        self.assertEqual(len(self.errors), 1)

        self.assertIn(
            "Controlled database failure",
            self.errors[0]
        )

        self.assertFalse(self.results)

    def test_16_bounded_error_message(self):

        self.runner.return_value.analyze.side_effect = (
            RuntimeError("x" * 5000)
        )

        self.execute_worker()

        self.assertEqual(len(self.errors), 1)
        self.assertLessEqual(len(self.errors[0]), 550)

    def test_17_failure_thread_completion(self):

        self.runner.return_value.analyze.side_effect = (
            RuntimeError("Controlled failure")
        )

        self.execute_worker()

        self.assertFalse(self.worker.isRunning())
        self.assertFalse(self.results)

    def test_18_event_accounting(self):

        self.execute_worker()

        self.assertEqual(
            self.results[0]["total_events"],
            12
        )

    def test_19_evidence_metadata(self):

        self.execute_worker()

        result = self.results[0]

        self.assertEqual(
            result["evidence_hash"],
            "a" * 64
        )

        self.assertEqual(
            result["evidence_bytes"],
            14078
        )

    def test_20_failure_has_no_success_progress(self):

        self.runner.return_value.analyze.side_effect = (
            RuntimeError("Controlled failure")
        )

        self.execute_worker()

        self.assertNotIn(
            "IDS analysis completed successfully.",
            self.progress
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
