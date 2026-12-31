"""Regression tests for persistent IDS executions."""

import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
from dataclasses import replace
from unittest.mock import patch

from database.connection_manager import create_connection
from database.migration_manager import run_migrations

from ids.execution_model import IDSExecution

from ids.execution_validator import (
    validate_execution,
    ExecutionValidationError
)

from database.ids_execution_repository import (
    insert_execution,
    get_execution,
    get_recent_executions,
    DuplicateEvidenceError,
    EvidenceIdentityConflictError
)


class IDSExecutionRepositoryTests(unittest.TestCase):

    def setUp(self):

        directory = TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        self.path = Path(directory.name) / "test.db"

        run_migrations(self.path)

        self.execution = IDSExecution(
            evidence_id="test-evidence",
            evidence_hash="a" * 64,
            engine="suricata",
            engine_version="8.0.3",
            started_at="2026-01-01T10:00:00.000000+00:00",
            completed_at="2026-01-01T10:00:01.000000+00:00",
            evidence_bytes=100,
            total_lines=1,
            total_events=1,
            malformed_events=0,
            blank_lines=0,
            candidate_alerts=0,
            normalized_alerts=0,
            rejected_alerts=0,
            duplicate_alerts=0,
            total_alerts=0
        )

        patcher = patch(
            "database.ids_execution_repository.get_connection",
            side_effect=lambda: create_connection(self.path)
        )

        patcher.start()

        self.addCleanup(patcher.stop)

    def store(self, execution=None):

        with closing(create_connection(self.path)) as conn:

            conn.execute("BEGIN IMMEDIATE")

            result = insert_execution(
                conn,
                execution or self.execution
            )

            conn.commit()

            return result

    def test_valid_metadata(self):

        self.assertEqual(
            validate_execution(self.execution),
            self.execution
        )

    def test_insert_execution(self):

        self.assertGreater(self.store(), 0)

    def test_retrieve_execution(self):

        execution_id = self.store()

        result = get_execution(execution_id)

        self.assertEqual(
            result["evidence_id"],
            self.execution.evidence_id
        )

        self.assertEqual(result["status"], "completed")

    def test_missing_execution(self):

        self.assertIsNone(get_execution(999))

    def test_empty_history(self):

        self.assertEqual(get_recent_executions(), [])

    def test_duplicate_evidence(self):

        self.store()

        with self.assertRaises(DuplicateEvidenceError):

            self.store()

    def test_duplicate_content_different_identifier(self):

        self.store()

        with self.assertRaises(DuplicateEvidenceError):

            self.store(
                replace(
                    self.execution,
                    evidence_id="another-evidence"
                )
            )

    def test_evidence_identity_conflict(self):

        self.store()

        with self.assertRaises(EvidenceIdentityConflictError):

            self.store(
                replace(
                    self.execution,
                    evidence_hash="b" * 64
                )
            )

    def test_transaction_required(self):

        with closing(create_connection(self.path)) as conn:

            with self.assertRaises(RuntimeError):

                insert_execution(conn, self.execution)

    def test_caller_rollback(self):

        with closing(create_connection(self.path)) as conn:

            conn.execute("BEGIN IMMEDIATE")

            insert_execution(conn, self.execution)

            conn.rollback()

        self.assertEqual(get_recent_executions(), [])

    def test_invalid_execution_identifiers(self):

        for value in (0, -1, True, "1", 2**63):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    get_execution(value)

    def test_invalid_query_limits(self):

        for value in (0, -1, True, 1001, "10"):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    get_recent_executions(value)

    def test_history_ordering_and_limit(self):

        first = self.store()

        second = self.store(
            replace(
                self.execution,
                evidence_id="second",
                evidence_hash="b" * 64
            )
        )

        rows = get_recent_executions()

        self.assertEqual(
            [row["execution_id"] for row in rows],
            [second, first]
        )

        self.assertEqual(
            len(get_recent_executions(limit=1)),
            1
        )

    def test_invalid_hashes(self):

        for value in ("", "x" * 64, "A" * 64, None):

            with self.subTest(value=value):

                with self.assertRaises(ExecutionValidationError):

                    validate_execution(
                        replace(
                            self.execution,
                            evidence_hash=value
                        )
                    )

    def test_invalid_engine(self):

        with self.assertRaises(ExecutionValidationError):

            validate_execution(
                replace(self.execution, engine="unknown")
            )

    def test_invalid_metadata_text(self):

        for value in ("", " ", " test", "a\nb", "x" * 257):

            with self.subTest(value=value):

                with self.assertRaises(ExecutionValidationError):

                    validate_execution(
                        replace(
                            self.execution,
                            evidence_id=value
                        )
                    )

    def test_invalid_timestamps(self):

        for value in (
            "invalid",
            "2026-01-01T10:00:00",
            "2026-01-01T10:00:00+00:00",
            None
        ):

            with self.subTest(value=value):

                with self.assertRaises(ExecutionValidationError):

                    validate_execution(
                        replace(
                            self.execution,
                            started_at=value
                        )
                    )

    def test_reversed_timestamps(self):

        with self.assertRaises(ExecutionValidationError):

            validate_execution(
                replace(
                    self.execution,
                    completed_at=(
                        "2026-01-01T09:00:00.000000+00:00"
                    )
                )
            )

    def test_invalid_counters(self):

        for value in (-1, True, 1.5, 2**63):

            with self.subTest(value=value):

                with self.assertRaises(ExecutionValidationError):

                    validate_execution(
                        replace(
                            self.execution,
                            evidence_bytes=value
                        )
                    )

    def test_line_accounting_mismatch(self):

        with self.assertRaises(ExecutionValidationError):

            validate_execution(
                replace(self.execution, total_lines=99)
            )

    def test_candidate_accounting_mismatch(self):

        with self.assertRaises(ExecutionValidationError):

            validate_execution(
                replace(self.execution, candidate_alerts=1)
            )

    def test_normalized_accounting_mismatch(self):

        with self.assertRaises(ExecutionValidationError):

            validate_execution(
                replace(
                    self.execution,
                    candidate_alerts=1,
                    normalized_alerts=1
                )
            )


if __name__ == "__main__":

    unittest.main(verbosity=2)
