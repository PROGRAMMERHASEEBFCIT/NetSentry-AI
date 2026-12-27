"""Extract resource-controlled traffic measurements."""

import shutil

from pathlib import Path

from core.resource_limits import (
    ResourceLimits,
    DEFAULT_RESOURCE_LIMITS
)

from core.resource_errors import ResourceLimitExceeded

from monitoring.bounded_subprocess import (
    BoundedSubprocessReader
)

from monitoring.traffic_metrics import TrafficMetrics


class TrafficCollector:

    def __init__(self, limits=None):

        if limits is None:

            limits = DEFAULT_RESOURCE_LIMITS

        if not isinstance(limits, ResourceLimits):

            raise TypeError("Invalid resource limits.")

        self.limits = limits

        self._reader = BoundedSubprocessReader(limits)

    @staticmethod
    def _validate_capture_file(capture_path):

        path = Path(capture_path)

        if path.is_symlink():

            raise ValueError(
                "Symbolic link captures are not supported."
            )

        path = path.resolve(strict=True)

        if not path.is_file():

            raise ValueError(
                "Capture path must be a regular file."
            )

        if path.suffix.lower() not in (
            ".pcap",
            ".pcapng"
        ):

            raise ValueError(
                "Unsupported capture file format."
            )

        return path

    @staticmethod
    def _find_tshark():

        executable = shutil.which("tshark")

        if executable is None:

            raise RuntimeError(
                "TShark executable was not found."
            )

        return executable

    def analyze(self, capture_path, duration_seconds):

        path = self._validate_capture_file(
            capture_path
        )

        TrafficMetrics(0, 0, duration_seconds)

        executable = self._find_tshark()

        command = [
            executable,
            "-n",
            "-r",
            str(path),
            "-T",
            "fields",
            "-e",
            "frame.len"
        ]

        packet_count = 0

        byte_count = 0

        with self._reader.open_lines(command) as lines:

            for line in lines:

                value = line.strip()

                if not value:

                    continue

                frame_length = int(value)

                if frame_length < 0:

                    raise ValueError(
                        "Invalid frame length."
                    )

                packet_count += 1

                if packet_count > self.limits.max_packets:

                    raise ResourceLimitExceeded(
                        "packet_count",
                        self.limits.max_packets,
                        packet_count
                    )

                byte_count += frame_length

        return TrafficMetrics(
            packet_count=packet_count,
            byte_count=byte_count,
            duration_seconds=duration_seconds
        )
