"""Extract aggregate traffic measurements from capture files."""

import shutil
import subprocess

from pathlib import Path

from monitoring.traffic_metrics import TrafficMetrics


class TrafficCollector:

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

        # Validate the supplied duration before analysis.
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

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=30,
            shell=False
        )

        if result.returncode != 0:

            raise RuntimeError(
                "TShark analysis failed: "
                + result.stderr.strip()[:500]
            )

        packet_count = 0
        byte_count = 0

        for line in result.stdout.splitlines():

            value = line.strip()

            if not value:
                continue

            frame_length = int(value)

            if frame_length < 0:

                raise ValueError(
                    "Invalid frame length."
                )

            packet_count += 1
            byte_count += frame_length

        return TrafficMetrics(
            packet_count=packet_count,
            byte_count=byte_count,
            duration_seconds=duration_seconds
        )
