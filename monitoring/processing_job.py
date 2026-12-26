"""Validated jobs for background capture processing."""

from dataclasses import dataclass
from pathlib import Path

from monitoring.measurement_window import MeasurementWindow


@dataclass(frozen=True, slots=True)
class ProcessingJob:

    sequence: int
    capture_path: Path
    window: MeasurementWindow

    def __post_init__(self):

        if type(self.sequence) is not int:
            raise TypeError("Sequence must be an integer.")

        if self.sequence < 1:
            raise ValueError("Sequence must be positive.")

        if not isinstance(self.capture_path, Path):
            raise TypeError("Capture path must be a Path.")

        if self.capture_path.suffix.lower() not in (
            ".pcap", ".pcapng"
        ):
            raise ValueError("Unsupported capture format.")

        if not isinstance(self.window, MeasurementWindow):
            raise TypeError("Invalid measurement window.")
