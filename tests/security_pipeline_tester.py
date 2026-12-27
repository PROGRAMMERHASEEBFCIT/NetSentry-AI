"""Integration tests for automatic live security processing."""

import os
import tempfile
import unittest

from contextlib import closing
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from core.events import EventType
from core.event_queue import BoundedEventQueue
from core.time_utils import normalize_timestamp

from database import alert_repository
from database import monitoring_repository
from database.db_manager import initialize_database
from database.connection_manager import create_connection

from intelligence.detection_config import DetectionConfig
from intelligence.security_features import SecurityFeatures

from monitoring.traffic_metrics import TrafficMetrics
from monitoring.measurement_window import MeasurementWindow
from monitoring.processing_job import ProcessingJob
from monitoring.security_result_handler import SecurityResultHandler

from frontend.widgets.live_security_panel import LiveSecurityPanel


APP = QApplication.instance() or QApplication([])


class SecurityPipelineTests(unittest.TestCase):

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

        self.queue = BoundedEventQueue(
            capacity=100
        )

        self.config = DetectionConfig(
            port_scan_threshold=10,
            cooldown_seconds=30
        )

        self.handler = SecurityResultHandler(
            self.run_id,
            self.queue,
            self.config
        )

    def make_job(self, sequence):

        start = self.start + timedelta(
            seconds=(sequence - 1) * 3
        )

        end = start + timedelta(seconds=3)

        return ProcessingJob(
            sequence=sequence,
            capture_path=Path("synthetic.pcap"),
            window=MeasurementWindow(
                start=start,
                end=end
            )
        )

    def scan_features(self):

        return SecurityFeatures(
            metrics=TrafficMetrics(15, 810, 3),
            tcp_packets=15,
            ipv4_packets=15,
            unique_sources=1,
            unique_destinations=1,
            initial_syn_packets=15,
            syn_by_source=(
                ("192.0.2.10", 15),
            ),
            syn_ports_by_pair=(
                ("192.0.2.10", "192.0.2.20", 15),
            )
        )

    def normal_features(self):

        return SecurityFeatures(
            metrics=TrafficMetrics(10, 1000, 3),
            udp_packets=10,
            ipv4_packets=10,
            unique_sources=1,
            unique_destinations=1
        )

    def process_scan(self, sequence=1):

        return self.handler(
            self.make_job(sequence),
            self.scan_features()
        )

    def security_stats(self):

        return self.handler.statistics()["security"]

    def test_initial_statistics(self):

        stats = self.security_stats()

        self.assertEqual(stats["generated"], 0)
        self.assertEqual(stats["persisted"], 0)
        self.assertEqual(stats["failures"], 0)

    def test_normal_traffic_no_alerts(self):

        self.handler(
            self.make_job(1),
            self.normal_features()
        )

        stats = self.security_stats()

        self.assertEqual(stats["generated"], 0)
        self.assertEqual(stats["analyzed_windows"], 1)

    def test_automatic_detection(self):

        self.process_scan()

        stats = self.security_stats()

        self.assertEqual(stats["generated"], 1)
        self.assertEqual(stats["persisted"], 1)

    def test_traffic_measurement_persisted(self):

        self.process_scan()

        rows = monitoring_repository.get_recent_metrics(
            self.run_id
        )

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["packet_count"], 15)
        self.assertEqual(rows[0]["byte_count"], 810)

    def test_security_alert_persisted(self):

        self.process_scan()

        rows = alert_repository.get_recent_alerts(
            self.run_id
        )

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["rule_id"], "NS-003")

    def test_event_delivery(self):

        self.process_scan()

        events = self.queue.drain(100)

        self.assertEqual(
            [event.event_type for event in events],
            [
                EventType.TRAFFIC_METRIC,
                EventType.SECURITY_ALERT
            ]
        )

    def test_event_database_link(self):

        self.process_scan()

        events = self.queue.drain(100)

        alert_event = events[1]

        stored = alert_repository.get_alert(
            alert_event.payload["alert_id"]
        )

        self.assertEqual(
            stored["run_id"],
            alert_event.run_id
        )

        self.assertEqual(
            stored["rule_id"],
            alert_event.payload["rule_id"]
        )

        self.assertEqual(
            stored["window_end"],
            alert_event.payload["window_end"]
        )

    def test_duplicate_suppression(self):

        self.process_scan(1)
        self.process_scan(2)

        stats = self.security_stats()

        self.assertEqual(stats["generated"], 2)
        self.assertEqual(stats["suppressed"], 1)
        self.assertEqual(stats["persisted"], 1)

    def test_cooldown_expiration(self):

        for sequence in range(1, 12):

            self.process_scan(sequence)

        stats = self.security_stats()

        self.assertEqual(stats["generated"], 11)
        self.assertEqual(stats["suppressed"], 9)
        self.assertEqual(stats["persisted"], 2)
        self.assertEqual(stats["analyzed_windows"], 11)

    def test_queue_saturation_preserves_alert(self):

        self.queue = BoundedEventQueue(
            capacity=1
        )

        self.handler = SecurityResultHandler(
            self.run_id,
            self.queue,
            self.config
        )

        self.process_scan()

        stats = self.security_stats()

        self.assertEqual(stats["persisted"], 1)
        self.assertEqual(stats["published"], 0)
        self.assertEqual(stats["event_rejections"], 1)
        self.assertEqual(stats["failures"], 0)

        stored = alert_repository.get_alert_statistics(
            self.run_id
        )

        self.assertEqual(stored["total"], 1)

    def test_detection_failure_accounting(self):

        with patch.object(
            self.handler._engine,
            "evaluate",
            side_effect=RuntimeError("Synthetic failure")
        ):

            with self.assertRaisesRegex(
                RuntimeError,
                "Synthetic failure"
            ):

                self.process_scan()

        stats = self.security_stats()

        self.assertEqual(stats["failures"], 1)

        self.assertIn(
            "Synthetic failure",
            stats["last_error"]
        )

        self.assertEqual(stats["analyzed_windows"], 0)

    def test_persistence_failure_accounting(self):

        with patch(
            "database.alert_repository.record_alert",
            side_effect=RuntimeError("Synthetic storage failure")
        ):

            with self.assertRaisesRegex(
                RuntimeError,
                "Synthetic storage failure"
            ):

                self.process_scan()

        stats = self.security_stats()

        self.assertEqual(stats["generated"], 1)
        self.assertEqual(stats["persisted"], 0)
        self.assertEqual(stats["failures"], 1)

    def test_invalid_feature_type(self):

        with self.assertRaises(TypeError):

            self.handler(
                self.make_job(1),
                "invalid"
            )

    def test_run_totals(self):

        self.process_scan(1)
        self.process_scan(2)

        run = monitoring_repository.get_run(
            self.run_id
        )

        self.assertEqual(run["total_packets"], 30)
        self.assertEqual(run["total_bytes"], 1620)

    def test_historical_alert_after_stop(self):

        self.process_scan()

        monitoring_repository.finish_run(
            self.run_id
        )

        rows = alert_repository.get_recent_alerts(
            self.run_id
        )

        self.assertEqual(len(rows), 1)

    def test_publisher_to_dashboard(self):

        self.process_scan()

        panel = LiveSecurityPanel()

        try:

            for event in self.queue.drain(100):

                panel.append_event(event)

            panel.update_statistics(
                self.security_stats(),
                "running"
            )

            self.assertEqual(
                panel.alert_table.rowCount(),
                1
            )

            self.assertEqual(
                panel.alert_table.item(0, 2).text(),
                "NS-003"
            )

            self.assertEqual(
                panel.persisted_card.value_label.text(),
                "1"
            )

            alert_id = int(
                panel.alert_table.item(0, 6).text()
            )

            self.assertIsNotNone(
                alert_repository.get_alert(alert_id)
            )

        finally:

            panel.close()
            panel.deleteLater()

            APP.processEvents()

    def test_database_integrity(self):

        self.process_scan()

        monitoring_repository.finish_run(
            self.run_id
        )

        with closing(create_connection(self.path)) as connection:

            self.assertEqual(
                connection.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0],
                "ok"
            )

            self.assertEqual(
                connection.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall(),
                []
            )


if __name__ == "__main__":

    unittest.main(verbosity=2)
