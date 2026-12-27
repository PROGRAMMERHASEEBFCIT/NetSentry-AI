"""Regression tests for persistent live security alerts."""

import sqlite3
import tempfile
import unittest

from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from core.events import EventSeverity

from core.time_utils import (
    normalize_timestamp,
    format_timestamp
)

from database import alert_repository
from database import monitoring_repository
from database.db_manager import initialize_database
from database.connection_manager import create_connection

from intelligence.security_alert import SecurityAlert


class AlertRepositoryTests(unittest.TestCase):

    def setUp(self):

        directory = tempfile.TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        self.path = Path(directory.name) / "test.db"

        patches = [
            patch(
                "database.db_manager.database_path",
                self.path
            ),
            patch(
                "database.monitoring_repository.get_connection",
                side_effect=lambda: create_connection(self.path)
            ),
            patch(
                "database.alert_repository.get_connection",
                side_effect=lambda: create_connection(self.path)
            )
        ]

        for patcher in patches:

            patcher.start()

            self.addCleanup(patcher.stop)

        initialize_database()

        self.run_id = monitoring_repository.start_run(
            "eth-test"
        )

        run = monitoring_repository.get_run(
            self.run_id
        )

        self.start = normalize_timestamp(
            run["started_at"]
        )

        self.end = self.start + timedelta(seconds=3)

        self.alert = SecurityAlert(
            rule_id="NS-003",
            title="Potential TCP port scanning",
            severity=EventSeverity.MEDIUM,
            description="Synthetic regression finding.",
            observed_value=25,
            threshold=20,
            unit="distinct ports",
            source="192.0.2.10",
            destination="192.0.2.20"
        )

    def record_measurement(self):

        return monitoring_repository.record_metric(
            self.run_id,
            format_timestamp(self.start),
            format_timestamp(self.end),
            25,
            1350
        )

    def record_alert(self, alert=None):

        return alert_repository.record_alert(
            self.run_id,
            format_timestamp(self.start),
            format_timestamp(self.end),
            alert or self.alert
        )

    def test_empty_alert_history(self):

        self.assertEqual(
            alert_repository.get_recent_alerts(
                self.run_id
            ),
            []
        )

    def test_empty_statistics(self):

        stats = alert_repository.get_alert_statistics(
            self.run_id
        )

        self.assertEqual(stats["total"], 0)
        self.assertEqual(stats["medium"], 0)

    def test_missing_measurement_rejected(self):

        with self.assertRaisesRegex(
            ValueError,
            "Matching traffic measurement"
        ):

            self.record_alert()

    def test_alert_persistence(self):

        self.record_measurement()

        alert_id = self.record_alert()

        self.assertGreater(alert_id, 0)

        stored = alert_repository.get_alert(alert_id)

        self.assertEqual(
            stored["run_id"],
            self.run_id
        )

        self.assertEqual(stored["rule_id"], "NS-003")

    def test_evidence_preservation(self):

        self.record_measurement()

        stored = alert_repository.get_alert(
            self.record_alert()
        )

        self.assertEqual(stored["observed_value"], 25)
        self.assertEqual(stored["threshold"], 20)
        self.assertEqual(stored["unit"], "distinct ports")
        self.assertEqual(stored["source"], "192.0.2.10")
        self.assertEqual(stored["destination"], "192.0.2.20")
        self.assertEqual(stored["severity"], "medium")

    def test_duplicate_alert_rejected(self):

        self.record_measurement()

        self.record_alert()

        with self.assertRaises(sqlite3.IntegrityError):

            self.record_alert()

        stats = alert_repository.get_alert_statistics(
            self.run_id
        )

        self.assertEqual(stats["total"], 1)

    def test_distinct_alerts_accepted(self):

        self.record_measurement()

        first = self.record_alert()

        second = self.record_alert(
            replace(
                self.alert,
                source="192.0.2.11"
            )
        )

        self.assertNotEqual(first, second)

    def test_severity_statistics(self):

        self.record_measurement()

        self.record_alert()

        self.record_alert(
            replace(
                self.alert,
                rule_id="NS-005",
                severity=EventSeverity.HIGH
            )
        )

        stats = alert_repository.get_alert_statistics(
            self.run_id
        )

        self.assertEqual(stats["medium"], 1)
        self.assertEqual(stats["high"], 1)
        self.assertEqual(stats["total"], 2)

    def test_recent_alert_ordering(self):

        self.record_measurement()

        first = self.record_alert()

        second = self.record_alert(
            replace(
                self.alert,
                source="192.0.2.11"
            )
        )

        rows = alert_repository.get_recent_alerts(
            self.run_id
        )

        self.assertEqual(
            [row["alert_id"] for row in rows],
            [second, first]
        )

    def test_retrieval_limit(self):

        self.record_measurement()

        self.record_alert()

        self.record_alert(
            replace(
                self.alert,
                source="192.0.2.11"
            )
        )

        rows = alert_repository.get_recent_alerts(
            self.run_id,
            limit=1
        )

        self.assertEqual(len(rows), 1)

    def test_invalid_retrieval_limit(self):

        for limit in (0, -1, 10001, True):

            with self.subTest(limit=limit):

                with self.assertRaises(ValueError):

                    alert_repository.get_recent_alerts(
                        self.run_id,
                        limit=limit
                    )

    def test_invalid_run_id(self):

        with self.assertRaises(ValueError):

            alert_repository.get_recent_alerts(0)

    def test_invalid_alert_id(self):

        with self.assertRaises(ValueError):

            alert_repository.get_alert(-1)

    def test_unknown_alert(self):

        self.assertIsNone(
            alert_repository.get_alert(999999)
        )

    def test_finished_run_rejects_alerts(self):

        self.record_measurement()

        monitoring_repository.finish_run(
            self.run_id
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "not active"
        ):

            self.record_alert()

    def test_historical_alert_access(self):

        self.record_measurement()

        alert_id = self.record_alert()

        monitoring_repository.finish_run(
            self.run_id
        )

        self.assertIsNotNone(
            alert_repository.get_alert(alert_id)
        )

    def test_invalid_window(self):

        with self.assertRaises(ValueError):

            alert_repository.record_alert(
                self.run_id,
                format_timestamp(self.end),
                format_timestamp(self.start),
                self.alert
            )

    def test_cascade_deletion(self):

        self.record_measurement()

        alert_id = self.record_alert()

        with closing(create_connection(self.path)) as connection:

            connection.execute(
                "DELETE FROM monitoring_runs WHERE run_id = ?",
                (self.run_id,)
            )

            connection.commit()

        self.assertIsNone(
            alert_repository.get_alert(alert_id)
        )

    def test_database_integrity(self):

        self.record_measurement()

        self.record_alert()

        with closing(create_connection(self.path)) as connection:

            integrity = connection.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0]

            violations = connection.execute(
                "PRAGMA foreign_key_check"
            ).fetchall()

        self.assertEqual(integrity, "ok")
        self.assertEqual(violations, [])


if __name__ == "__main__":

    unittest.main(verbosity=2)
