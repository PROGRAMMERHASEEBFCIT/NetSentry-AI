"""Qt background worker for continuous network monitoring."""

from PySide6.QtCore import QThread, Signal

from monitoring.capture_config import CaptureConfig
from monitoring.live_pipeline import LiveMonitoringPipeline


class MonitoringWorker(QThread):

    monitoring_completed = Signal(dict)
    error_occurred = Signal(str)

    def __init__(
        self,
        config,
        parent=None,
        duration_seconds=None
    ):

        super().__init__(parent)

        if not isinstance(config, CaptureConfig):
            raise TypeError("Invalid capture configuration.")

        self._config = config
        self._duration_seconds = duration_seconds

        self._pipeline = LiveMonitoringPipeline()

    def run(self):

        try:

            result = self._pipeline.run(
                self._config,
                duration_seconds=self._duration_seconds
            )

        except Exception as error:

            self.error_occurred.emit(
                f"{type(error).__name__}: "
                f"{str(error)[:500]}"
            )

        else:

            self.monitoring_completed.emit(result)

    def request_stop(self):

        self._pipeline.request_stop()

    def statistics(self):

        return self._pipeline.statistics()

    def drain_events(self, limit=100):

        return self._pipeline.drain_events(limit=limit)
