"""End-to-end regression tests for IDS persistence."""

import hashlib
import json
import sqlite3
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
from unittest.mock import patch

from database.connection_manager import create_connection
from database.migration_manager import run_migrations

from database.ids_execution_repository import (
    DuplicateEvidenceError,
    EvidenceIdentityConflictError
)

from database.ids_alert_repository import insert_alert

from ids.eve_config import EveReaderConfig
from ids.eve_reader import EveResourceLimitExceeded
from ids.persistence_pipeline import IDSPersistencePipeline


class IDSPersistenceTests(unittest.TestCase):

    def setUp(self):

        directory = TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)

        self.path = self.root / "test.db"

        self.evidence = self.root / "eve.json"

        run_migrations(self.path)

        self.pipeline = IDSPersistencePipeline()

        self.events = [
            self.make_alert(number)
            for number in range(1, 6)
        ]

        self.write_events(self.events)

        patcher = patch(
            "ids.persistence_pipeline.get_connection",
            side_effect=lambda: create_connection(self.path)
        )

        self.connection_factory = patcher.start()

        self.addCleanup(patcher.stop)

    def make_alert(self, packet_number):

        return {
            "timestamp": "2026-01-01T10:00:00.000000+00:00",
            "event_type": "alert",
            "src_ip": "192.0.2.10",
            "dest_ip": "198.51.100.20",
            "proto": "ICMP",
            "flow_id": 123456,
            "pcap_cnt": packet_number,
            "alert": {
                "signature_id": 1000001,
                "rev": 1,
                "signature": "Controlled test detection",
                "category": "Test",
                "severity": 3,
                "action": "allowed"
            }
        }

    def write_events(self, events):

        content = "".join(
            json.dumps(event) + "\n"
            for event in events
        )

        self.evidence.write_text(
            content,
            encoding="utf-8"
        )

    def persist(self, evidence_id="test-evidence"):

        return self.pipeline.persist(
            self.evidence,
            evidence_id=evidence_id,
            engine_version="8.0.3"
        )

    def counts(self):

        with closing(create_connection(self.path)) as conn:

            executions = conn.execute(
                "SELECT COUNT(*) FROM ids_executions"
            ).fetchone()[0]

            alerts = conn.execute(
                "SELECT COUNT(*) FROM ids_alerts"
            ).fetchone()[0]

            return executions, alerts

    def metadata(self):

        with closing(create_connection(self.path)) as conn:

            conn.row_factory = sqlite3.Row

            row = conn.execute(
                "SELECT * FROM ids_executions"
            ).fetchone()

            return dict(row)

    def test_successful_persistence(self):

        result = self.persist()

        self.assertEqual(result.stored_alerts, 5)

        self.assertEqual(self.counts(), (1, 5))

    def test_evidence_hash(self):

        expected = hashlib.sha256(
            self.evidence.read_bytes()
        ).hexdigest()

        self.persist()

        self.assertEqual(
            self.metadata()["evidence_hash"],
            expected
        )

    def test_evidence_size(self):

        self.persist()

        self.assertEqual(
            self.metadata()["evidence_bytes"],
            self.evidence.stat().st_size
        )

    def test_execution_accounting(self):

        self.persist()

        metadata = self.metadata()

        self.assertEqual(metadata["total_events"], 5)

        self.assertEqual(metadata["candidate_alerts"], 5)

        self.assertEqual(metadata["normalized_alerts"], 5)

        self.assertEqual(metadata["total_alerts"], 5)

    def test_repeated_import_rejected(self):

        self.persist()

        with self.assertRaises(DuplicateEvidenceError):

            self.persist()

        self.assertEqual(self.counts(), (1, 5))

    def test_cross_identifier_duplicate(self):

        self.persist()

        with self.assertRaises(DuplicateEvidenceError):

            self.persist("different-evidence-id")

        self.assertEqual(self.counts(), (1, 5))

    def test_evidence_identity_conflict(self):

        self.persist()

        self.write_events(self.events[:2])

        with self.assertRaises(EvidenceIdentityConflictError):

            self.persist()

        self.assertEqual(self.counts(), (1, 5))

    def test_new_pipeline_duplicate_protection(self):

        self.persist()

        self.pipeline = IDSPersistencePipeline()

        with self.assertRaises(DuplicateEvidenceError):

            self.persist()

        self.assertEqual(self.counts(), (1, 5))

    def test_internal_alert_deduplication(self):

        self.write_events(
            self.events + [self.events[0]]
        )

        self.persist()

        self.assertEqual(self.counts(), (1, 5))

        metadata = self.metadata()

        self.assertEqual(metadata["duplicate_alerts"], 1)

        self.assertEqual(metadata["candidate_alerts"], 6)

    def test_invalid_alert_rejection(self):

        invalid = self.make_alert(6)

        invalid["alert"]["signature_id"] = 0

        self.write_events(self.events + [invalid])

        self.persist()

        self.assertEqual(self.counts(), (1, 5))

        self.assertEqual(
            self.metadata()["rejected_alerts"],
            1
        )

    def test_non_alert_events(self):

        self.write_events(
            self.events + [
                {"event_type": "stats"},
                {"event_type": "flow"}
            ]
        )

        self.persist()

        self.assertEqual(self.counts(), (1, 5))

        self.assertEqual(
            self.metadata()["total_events"],
            7
        )

    def test_malformed_line_accounting(self):

        with self.evidence.open("ab") as stream:

            stream.write(b"invalid-json\n")

        self.persist()

        self.assertEqual(self.counts(), (1, 5))

        self.assertEqual(
            self.metadata()["malformed_events"],
            1
        )

    def test_blank_line_accounting(self):

        with self.evidence.open("ab") as stream:

            stream.write(b"\n")

        self.persist()

        self.assertEqual(
            self.metadata()["blank_lines"],
            1
        )

    def test_zero_alert_execution(self):

        self.write_events([
            {"event_type": "stats"}
        ])

        result = self.persist()

        self.assertEqual(result.stored_alerts, 0)

        self.assertEqual(self.counts(), (1, 0))

    def test_resource_limit_prevents_persistence(self):

        self.pipeline = IDSPersistencePipeline(
            EveReaderConfig(max_events=3)
        )

        with self.assertRaises(EveResourceLimitExceeded):

            self.persist()

        self.assertEqual(self.counts(), (0, 0))

        self.connection_factory.assert_not_called()

    def test_transactional_rollback(self):

        attempts = 0

        def failing_insert(connection, execution_id, alert):

            nonlocal attempts

            attempts += 1

            if attempts == 3:

                raise sqlite3.OperationalError(
                    "Simulated insertion failure"
                )

            return insert_alert(
                connection,
                execution_id,
                alert
            )

        with patch(
            "ids.persistence_pipeline.insert_alert",
            side_effect=failing_insert
        ):

            with self.assertRaises(sqlite3.OperationalError):

                self.persist()

        self.assertEqual(attempts, 3)

        self.assertEqual(self.counts(), (0, 0))

    def test_retry_after_failure(self):

        with patch(
            "ids.persistence_pipeline.insert_alert",
            side_effect=sqlite3.OperationalError(
                "Simulated failure"
            )
        ):

            with self.assertRaises(sqlite3.OperationalError):

                self.persist()

        self.assertEqual(self.counts(), (0, 0))

        result = self.persist()

        self.assertEqual(result.stored_alerts, 5)

        self.assertEqual(self.counts(), (1, 5))

    def test_database_integrity(self):

        self.persist()

        with closing(create_connection(self.path)) as conn:

            self.assertEqual(
                conn.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0],
                "ok"
            )

            self.assertEqual(
                conn.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall(),
                []
            )


if __name__ == "__main__":

    unittest.main(verbosity=2)
