"""Integration tests for the complete IDS ingestion pipeline."""

import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

from ids.eve_config import EveReaderConfig
from ids.eve_reader import EveResourceLimitExceeded
from ids.alert_validators import AlertValidationError
from ids.ingestion_pipeline import IDSIngestionPipeline

from tests.alert_normalizer_tester import make_alert_event


class IDSIngestionTests(unittest.TestCase):

    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "eve.json"

    def write_events(self, events):
        with self.path.open("w", encoding="utf-8") as file:
            for event in events:
                file.write(json.dumps(event) + "\n")

    def ingest(self, events, config=None):
        self.write_events(events)
        pipeline = IDSIngestionPipeline(config)
        alerts = list(
            pipeline.ingest(self.path, "test-evidence")
        )
        return pipeline, alerts

    def test_valid_alert(self):
        pipeline, alerts = self.ingest([make_alert_event()])
        self.assertEqual(len(alerts), 1)
        self.assertTrue(pipeline.statistics.completed)

    def test_non_alert_events(self):
        pipeline, alerts = self.ingest([
            {"event_type": "flow"},
            {"event_type": "stats"},
            {"event_type": "dns"}
        ])
        self.assertEqual(alerts, [])
        self.assertEqual(
            pipeline.statistics.candidate_alerts, 0
        )

    def test_duplicate_alerts(self):
        event = make_alert_event()
        pipeline, alerts = self.ingest([event, event])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            pipeline.statistics.duplicate_alerts, 1
        )

    def test_distinct_packets(self):
        first = make_alert_event()
        second = make_alert_event()
        second["pcap_cnt"] = 2
        pipeline, alerts = self.ingest([first, second])
        self.assertEqual(len(alerts), 2)

    def test_invalid_alert_rejected(self):
        event = make_alert_event()
        event["src_ip"] = "invalid"
        pipeline, alerts = self.ingest([event])
        self.assertEqual(alerts, [])
        self.assertEqual(
            pipeline.statistics.rejected_alerts, 1
        )

    def test_malformed_json_isolated(self):
        self.path.write_text(
            "broken\n" + json.dumps(make_alert_event()) + "\n"
        )
        pipeline = IDSIngestionPipeline()
        alerts = list(
            pipeline.ingest(self.path, "test-evidence")
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            pipeline.statistics.reader_statistics.malformed_events,
            1
        )

    def test_unknown_event_classified(self):
        pipeline, _ = self.ingest([
            {"event_type": "future_event"}
        ])
        self.assertEqual(
            pipeline.statistics.categories["unknown"], 1
        )

    def test_invalid_event_classified(self):
        pipeline, _ = self.ingest([{}])
        self.assertEqual(
            pipeline.statistics.categories["invalid"], 1
        )

    def test_error_provenance(self):
        invalid = make_alert_event()
        invalid["timestamp"] = "invalid"
        pipeline, _ = self.ingest([
            {"event_type": "flow"},
            invalid
        ])
        self.assertEqual(
            pipeline.statistics.errors[0].line_number, 2
        )

    def test_error_retention_limit(self):
        event = make_alert_event()
        event["src_ip"] = "invalid"
        pipeline, _ = self.ingest(
            [event] * 10,
            EveReaderConfig(max_error_samples=2)
        )
        self.assertEqual(
            pipeline.statistics.rejected_alerts, 10
        )
        self.assertEqual(
            len(pipeline.statistics.errors), 2
        )

    def test_empty_evidence(self):
        pipeline, alerts = self.ingest([])
        self.assertEqual(alerts, [])
        self.assertTrue(pipeline.statistics.completed)

    def test_resource_failure_propagated(self):
        self.write_events([
            make_alert_event(),
            make_alert_event()
        ])
        pipeline = IDSIngestionPipeline(
            EveReaderConfig(max_events=1)
        )
        with self.assertRaises(EveResourceLimitExceeded):
            list(pipeline.ingest(self.path, "test"))
        self.assertFalse(pipeline.statistics.completed)
        self.assertIsNotNone(
            pipeline.statistics.reader_statistics
        )

    def test_pipeline_reuse(self):
        pipeline, _ = self.ingest([make_alert_event()])
        alerts = list(
            pipeline.ingest(self.path, "test-evidence")
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            pipeline.statistics.emitted_alerts, 1
        )

    def test_interrupted_pipeline(self):
        self.write_events([make_alert_event()])
        pipeline = IDSIngestionPipeline()
        stream = pipeline.ingest(self.path, "test")
        try:
            next(stream)
        finally:
            stream.close()
        self.assertFalse(pipeline.statistics.completed)
        self.assertIsNotNone(
            pipeline.statistics.reader_statistics
        )

    def test_overlapping_pipeline(self):
        self.write_events([make_alert_event()])
        pipeline = IDSIngestionPipeline()
        stream = pipeline.ingest(self.path, "test")
        try:
            next(stream)
            with self.assertRaises(RuntimeError):
                next(pipeline.ingest(self.path, "test"))
        finally:
            stream.close()

    def test_recovery_after_interruption(self):
        self.write_events([make_alert_event()])
        pipeline = IDSIngestionPipeline()
        stream = pipeline.ingest(self.path, "test")
        try:
            next(stream)
        finally:
            stream.close()
        alerts = list(
            pipeline.ingest(self.path, "test")
        )
        self.assertEqual(len(alerts), 1)
        self.assertTrue(pipeline.statistics.completed)

    def test_invalid_evidence_identifier(self):
        self.write_events([make_alert_event()])
        pipeline = IDSIngestionPipeline()
        with self.assertRaises(AlertValidationError):
            list(pipeline.ingest(self.path, ""))

    def test_accounting_consistency(self):
        event = make_alert_event()
        invalid = make_alert_event()
        invalid["dest_port"] = -1

        pipeline, alerts = self.ingest([
            event,
            event,
            invalid,
            {"event_type": "stats"}
        ])

        stats = pipeline.statistics

        self.assertEqual(
            stats.candidate_alerts,
            stats.normalized_alerts + stats.rejected_alerts
        )

        self.assertEqual(
            stats.normalized_alerts,
            stats.emitted_alerts + stats.duplicate_alerts
        )

        self.assertEqual(
            sum(stats.categories.values()),
            stats.reader_statistics.valid_events
        )

        self.assertEqual(len(alerts), stats.emitted_alerts)


if __name__ == "__main__":
    unittest.main()
