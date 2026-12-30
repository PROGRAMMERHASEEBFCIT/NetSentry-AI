"""Resource-bounded streaming reader for Suricata EVE JSON."""

import json
import math
import os
import stat

from pathlib import Path
from dataclasses import dataclass

from ids.eve_config import EveReaderConfig

from ids.eve_statistics import EveReadStatistics


class EveReadError(RuntimeError):
    """Raised when evidence ingestion cannot continue."""


class EveResourceLimitExceeded(EveReadError):
    """Raised when an ingestion resource limit is exceeded."""


@dataclass(frozen=True, slots=True)
class EveRecord:
    """Parsed event with its original evidence location."""

    line_number: int

    event: dict


def reject_json_constant(value):

    raise ValueError("Non-standard JSON constant")


def parse_finite_float(value):

    result = float(value)

    if not math.isfinite(result):

        raise ValueError("Non-finite JSON number")

    return result


def reject_duplicate_keys(pairs):

    result = {}

    for key, value in pairs:

        if key in result:

            raise ValueError("Duplicate JSON key")

        result[key] = value

    return result


class EveReader:
    """Read and validate newline-delimited EVE records."""

    def __init__(self, config=None):

        self.config = (
            config
            if config is not None
            else EveReaderConfig()
        )

        if not isinstance(
            self.config,
            EveReaderConfig
        ):

            raise TypeError(
                "Expected EveReaderConfig"
            )

        self.statistics = EveReadStatistics()

        self._active = False

    def _record_error(self, reason):

        self.statistics.record_error(
            line_number=self.statistics.total_lines,
            reason=reason,
            max_samples=self.config.max_error_samples
        )

    def read(self, file_path):

        if self._active:

            raise EveReadError(
                "Reader already has an active session"
            )

        self._active = True

        self.statistics = EveReadStatistics()

        try:

            path = Path(file_path).expanduser()

            if not path.is_file():

                raise EveReadError(
                    "EVE evidence must be a regular file"
                )

            flags = os.O_RDONLY | os.O_NONBLOCK

            descriptor = os.open(path, flags)

            with os.fdopen(descriptor, "rb") as file:

                metadata = os.fstat(file.fileno())

                if not stat.S_ISREG(metadata.st_mode):

                    raise EveReadError(
                        "EVE evidence must be a regular file"
                    )

                if (
                    metadata.st_size
                    > self.config.max_file_bytes
                ):

                    raise EveResourceLimitExceeded(
                        "EVE file exceeds size limit"
                    )

                while True:

                    remaining = (
                        self.config.max_file_bytes
                        - self.statistics.bytes_read
                    )

                    read_limit = min(
                        self.config.max_line_bytes + 1,
                        remaining + 1
                    )

                    raw = file.readline(read_limit)

                    if not raw:

                        self.statistics.completed = True

                        break

                    self.statistics.bytes_read += len(raw)

                    if (
                        self.statistics.bytes_read
                        > self.config.max_file_bytes
                    ):

                        raise EveResourceLimitExceeded(
                            "EVE byte budget exceeded"
                        )

                    if (
                        self.statistics.total_lines
                        >= self.config.max_events
                    ):

                        raise EveResourceLimitExceeded(
                            "EVE physical line limit exceeded"
                        )

                    self.statistics.total_lines += 1

                    if (
                        len(raw)
                        > self.config.max_line_bytes
                    ):

                        raise EveResourceLimitExceeded(
                            "EVE line exceeds size limit"
                        )

                    if not raw.strip():

                        self.statistics.blank_lines += 1

                        continue

                    try:

                        text = raw.decode("utf-8")

                    except UnicodeDecodeError:

                        self._record_error(
                            "Invalid UTF-8 encoding"
                        )

                        continue

                    try:

                        event = json.loads(
                            text,
                            parse_constant=reject_json_constant,
                            parse_float=parse_finite_float,
                            object_pairs_hook=reject_duplicate_keys
                        )

                    except (
                        ValueError,
                        RecursionError
                    ):

                        self._record_error(
                            "Malformed JSON"
                        )

                        continue

                    if not isinstance(event, dict):

                        self._record_error(
                            "JSON record is not an object"
                        )

                        continue

                    self.statistics.valid_events += 1

                    yield EveRecord(
                        line_number=(
                            self.statistics.total_lines
                        ),
                        event=event
                    )

        except OSError as error:

            raise EveReadError(
                "Unable to access EVE evidence"
            ) from error

        finally:

            self._active = False
