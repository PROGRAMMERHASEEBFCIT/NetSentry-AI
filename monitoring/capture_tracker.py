"""Track completed rotating capture files."""

import re

from pathlib import Path


class CaptureFileTracker:

    FILE_PATTERN = re.compile(
        r"capture_(\d+)_(\d{14})\.pcapng"
    )

    def __init__(self, directory):

        self.directory = Path(directory).resolve(
            strict=True
        )

        if not self.directory.is_dir():

            raise ValueError(
                "Capture directory does not exist."
            )

        self._last_processed = 0
        self._processed_count = 0
        self._missing_count = 0

    def _discover(self):

        files = []

        for path in self.directory.glob("*.pcapng"):

            if path.is_symlink():
                continue

            if not path.is_file():
                continue

            match = self.FILE_PATTERN.fullmatch(
                path.name
            )

            if match is None:
                continue

            sequence = int(match.group(1))

            if sequence <= 0:
                continue

            files.append((sequence, path))

        files.sort(key=lambda item: item[0])

        return files

    def pending_files(self, capture_running=True):

        files = self._discover()

        if capture_running and files:

            # The newest file may still be open.
            files = files[:-1]

        return [
            (sequence, path)
            for sequence, path in files
            if sequence > self._last_processed
        ]

    def mark_processed(self, sequence):

        if type(sequence) is not int:

            raise TypeError(
                "Sequence must be an integer."
            )

        if sequence <= self._last_processed:

            raise ValueError(
                "Capture already processed or out of order."
            )

        missing = (
            sequence - self._last_processed - 1
        )

        self._missing_count += missing

        self._last_processed = sequence

        self._processed_count += 1

    def statistics(self):

        return {
            "last_processed_sequence":
                self._last_processed,

            "processed_files":
                self._processed_count,

            "missing_files":
                self._missing_count
        }
