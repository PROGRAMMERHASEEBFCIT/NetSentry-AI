"""Process traffic measurements and live security findings."""

from threading import Lock
import sqlite3

from core.resource_errors import ResourceLimitExceeded

from database import topology_repository

from core.time_utils import format_timestamp

from intelligence.security_features import SecurityFeatures

from intelligence.detection_engine import DetectionEngine

from intelligence.alert_deduplicator import AlertDeduplicator

from monitoring.result_handler import PersistentResultHandler

from monitoring.alert_publisher import AlertPublisher


class SecurityResultHandler(PersistentResultHandler):

    def __init__(
        self,
        run_id,
        event_queue,
        detection_config=None
    ):

        super().__init__(
            run_id,
            event_queue
        )

        self._engine = DetectionEngine(
            detection_config
        )

        self._deduplicator = AlertDeduplicator(
            cooldown_seconds=(
                self._engine.config.cooldown_seconds
            )
        )

        self._alert_publisher = AlertPublisher(
            event_queue
        )

        self._security_lock = Lock()

        self._security_windows = 0

        self._alerts_generated = 0

        self._alerts_suppressed = 0

        self._alerts_persisted = 0

        self._alerts_published = 0

        self._alert_event_rejections = 0

        self._security_failures = 0

        self._last_security_error = None

        self._observation_origin = None

        self._topology_lock = Lock()

        self._topology_persisted = 0

        self._topology_failures = 0

        self._topology_skipped = 0

        self._topology_new_endpoints = 0

        self._topology_new_connections = 0

        self._topology_mapped_packets = 0

        self._topology_mapped_bytes = 0

        self._last_topology_error = None

    def _process_topology(self, result, features):

        with self._topology_lock:

            if features.topology_error is not None:

                self._topology_failures += 1

                self._last_topology_error = (
                    features.topology_error
                )

                return

            if features.topology is None:

                self._topology_skipped += 1

                return

            try:

                stored = topology_repository.record_topology(
                    run_id=self._run_id,
                    metric_id=result["metric_id"],
                    snapshot=features.topology
                )

            except (
                ResourceLimitExceeded,
                sqlite3.Error,
                OverflowError
            ) as error:

                self._topology_failures += 1

                self._last_topology_error = (
                    f"{type(error).__name__}: "
                    f"{str(error)[:250]}"
                )

                return

            self._topology_persisted += 1

            self._topology_new_endpoints += (
                stored["new_endpoints"]
            )

            self._topology_new_connections += (
                stored["new_connections"]
            )

            self._topology_mapped_packets += (
                stored["mapped_packets"]
            )

            self._topology_mapped_bytes += (
                stored["mapped_bytes"]
            )

    def __call__(self, job, features):

        if not isinstance(features, SecurityFeatures):

            raise TypeError(
                "Expected SecurityFeatures."
            )

        result = super().__call__(
            job,
            features.metrics
        )

        with self._security_lock:

            try:

                if self._observation_origin is None:

                    self._observation_origin = (
                        job.window.start
                    )

                observed_at = (
                    job.window.end
                    - self._observation_origin
                ).total_seconds()

                alerts = self._engine.evaluate(
                    features
                )

                self._alerts_generated += len(alerts)

                for alert in alerts:

                    allowed = self._deduplicator.allow(
                        alert,
                        observed_at
                    )

                    if not allowed:

                        self._alerts_suppressed += 1

                        continue

                    published = (
                        self._alert_publisher.publish(
                            run_id=self._run_id,
                            window_start=format_timestamp(
                                job.window.start
                            ),
                            window_end=format_timestamp(
                                job.window.end
                            ),
                            alert=alert
                        )
                    )

                    self._alerts_persisted += 1

                    if published["event_published"]:

                        self._alerts_published += 1

                    else:

                        self._alert_event_rejections += 1

                self._security_windows += 1

            except Exception as error:

                self._security_failures += 1

                self._last_security_error = (
                    f"{type(error).__name__}: "
                    f"{str(error)[:300]}"
                )

                raise

        self._process_topology(
            result,
            features
        )

        return result

    def statistics(self):

        result = super().statistics()

        with self._security_lock:

            result["security"] = {
                "analyzed_windows": (
                    self._security_windows
                ),
                "generated": self._alerts_generated,
                "suppressed": self._alerts_suppressed,
                "persisted": self._alerts_persisted,
                "published": self._alerts_published,
                "event_rejections": (
                    self._alert_event_rejections
                ),
                "failures": self._security_failures,
                "last_error": self._last_security_error,
                "deduplication": (
                    self._deduplicator.statistics()
                )
            }

        with self._topology_lock:

            result["topology"] = {
                "persisted_windows": self._topology_persisted,
                "failed_windows": self._topology_failures,
                "skipped_windows": self._topology_skipped,
                "new_endpoints": self._topology_new_endpoints,
                "new_connections": self._topology_new_connections,
                "mapped_packets": self._topology_mapped_packets,
                "mapped_bytes": self._topology_mapped_bytes,
                "last_error": self._last_topology_error
            }

        return result
