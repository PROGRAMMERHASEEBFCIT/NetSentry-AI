"""Regression tests for persistent IDS alert operations."""

import sqlite3
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from unittest.mock import patch

from database.connection_manager import create_connection
from database.migration_manager import run_migrations

from database.ids_execution_repository import insert_execution

from database.ids_alert_repository import (
    insert_alert,
    get_alert,
    get_recent_alerts,
    get_alert_statistics
)

from ids.execution_model import IDSExecution

from ids.alert_model import IDSAlert, AlertSeverity


class IDSAlertRepositoryTests(unittest.TestCase):

    def setUp(self):

        directory = TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        self.path = Path(directory.name) / "test.db"

        run_migrations(self.path)

        execution = IDSExecution(
            evidence_id="test-evidence",
            evidence_hash="a" * 64,
            engine="suricata",
            engine_version="8.0.3",
            started_at="2026-01-01T10:00:00.000000+00:00",
            completed_at="2026-01-01T10:00:01.000000+00:00",
            evidence_bytes=1000,
            total_lines=3,
            total_events=3,
            malformed_events=0,
            blank_lines=0,
            candidate_alerts=1,
            normalized_alerts=1,
            rejected_alerts=0,
            duplicate_alerts=0,
            total_alerts=1
        )

        self.alert = IDSAlert(
            engine="suricata",
            signature_id=1000001,
            signature_revision=1,
            signature="Controlled test detection",
            category="Test",
            severity=AlertSeverity.LOW,
            original_severity=3,
            timestamp=datetime(
                2026, 1, 1, 10, 0,
                tzinfo=timezone.utc
            ),
            source_ip="192.0.2.10",
            destination_ip="198.51.100.20",
            source_port=None,
            destination_port=None,
            protocol="ICMP",
            application_protocol=None,
            flow_id="18446744073709551615",
            packet_number=1,
            action="allowed",
            evidence_id="test-evidence",
            line_number=1
        )

        with closing(create_connection(self.path)) as conn:

            conn.execute("BEGIN IMMEDIATE")

            self.execution_id = insert_execution(
                conn,
                execution
            )

            conn.commit()

        patcher = patch(
            "database.ids_alert_repository.get_connection",
            side_effect=lambda: create_connection(self.path)
        )

        patcher.start()

        self.addCleanup(patcher.stop)

    def store(self, alert=None, execution_id=None):

        if execution_id is None:

            execution_id = self.execution_id

        with closing(create_connection(self.path)) as conn:

            conn.execute("BEGIN IMMEDIATE")

            result = insert_alert(
                conn,
                execution_id,
                alert or self.alert
            )

            conn.commit()

            return result

    def test_insert_alert(self):

        self.assertGreater(self.store(), 0)

    def test_alert_retrieval(self):

        result = get_alert(self.store())

        self.assertEqual(
            result["signature_id"],
            self.alert.signature_id
        )

        self.assertEqual(
            result["signature"],
            self.alert.signature
        )

    def test_unsigned_flow_identifier(self):

        result = get_alert(self.store())

        self.assertEqual(
            result["flow_id"],
            "18446744073709551615"
        )

    def test_fingerprint_storage(self):

        result = get_alert(self.store())

        self.assertRegex(
            result["fingerprint"],
            r"^[0-9a-f]{64}$"
        )

    def test_missing_alert(self):

        self.assertIsNone(get_alert(999))

    def test_empty_history(self):

        self.assertEqual(get_recent_alerts(), [])

    def test_duplicate_alert_rejected(self):

        self.store()

        with self.assertRaises(sqlite3.IntegrityError):

            self.store()

    def test_duplicate_fingerprint_different_line(self):

        self.store()

        with self.assertRaises(sqlite3.IntegrityError):

            self.store(
                replace(self.alert, line_number=2)
            )

    def test_missing_execution_rejected(self):

        with self.assertRaises(ValueError):

            self.store(execution_id=999)

    def test_evidence_mismatch_rejected(self):

        with self.assertRaises(ValueError):

            self.store(
                replace(
                    self.alert,
                    evidence_id="wrong-evidence"
                )
            )

    def test_evidence_line_boundary(self):

        with self.assertRaises(ValueError):

            self.store(
                replace(self.alert, line_number=4)
            )

    def test_transaction_required(self):

        with closing(create_connection(self.path)) as conn:

            with self.assertRaises(RuntimeError):

                insert_alert(
                    conn,
                    self.execution_id,
                    self.alert
                )

    def test_execution_filter(self):

        self.store()

        self.assertEqual(
            len(get_recent_alerts(
                execution_id=self.execution_id
            )),
            1
        )

        self.assertEqual(
            get_recent_alerts(execution_id=999),
            []
        )

    def test_severity_filter(self):

        self.store()

        self.assertEqual(
            len(get_recent_alerts(severity="low")),
            1
        )

        self.assertEqual(
            get_recent_alerts(severity="high"),
            []
        )

    def test_source_endpoint_filter(self):

        self.store()

        self.assertEqual(
            len(get_recent_alerts(
                endpoint="192.0.2.10"
            )),
            1
        )

    def test_destination_endpoint_filter(self):

        self.store()

        self.assertEqual(
            len(get_recent_alerts(
                endpoint="198.51.100.20"
            )),
            1
        )

    def test_combined_filters(self):

        self.store()

        self.assertEqual(
            len(get_recent_alerts(
                execution_id=self.execution_id,
                severity="low",
                endpoint="192.0.2.10",
                limit=1
            )),
            1
        )

    def test_statistics(self):

        self.store()

        stats = get_alert_statistics(
            self.execution_id
        )

        self.assertEqual(stats["total"], 1)

        self.assertEqual(stats["low"], 1)

        self.assertEqual(stats["critical"], 0)

    def test_empty_statistics(self):

        self.assertEqual(
            get_alert_statistics()["total"],
            0
        )

    def test_invalid_limits(self):

        for value in (0, -1, True, 1001):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    get_recent_alerts(limit=value)

    def test_invalid_severity_filter(self):

        with self.assertRaises(ValueError):

            get_recent_alerts(severity="invalid")

    def test_invalid_endpoint_filter(self):

        with self.assertRaises(ValueError):

            get_recent_alerts(endpoint="not-an-ip")

    def test_cascade_deletion(self):

        self.store()

        with closing(create_connection(self.path)) as conn:

            conn.execute(
                "DELETE FROM ids_executions "
                "WHERE execution_id = ?",
                (self.execution_id,)
            )

            conn.commit()

        self.assertEqual(get_recent_alerts(), [])

    def test_invalid_flow_identifier(self):

        for value in (
            "01",
            "-1",
            "18446744073709551616"
        ):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    self.store(
                        replace(self.alert, flow_id=value)
                    )


if __name__ == "__main__":

    unittest.main(verbosity=2)
