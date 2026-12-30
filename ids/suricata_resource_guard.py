"""Runtime output accounting for offline Suricata analysis."""

from pathlib import Path


class SuricataOutputLimitExceeded(RuntimeError):
    """Raised when an IDS run exceeds its output budget."""


class SuricataResourceGuard:

    def __init__(self, max_output_bytes):

        if type(max_output_bytes) is not int:
            raise TypeError(
                "Output budget must be an integer"
            )

        if max_output_bytes < 1:
            raise ValueError(
                "Output budget must be positive"
            )

        self.max_output_bytes = max_output_bytes

    def measure_output(self, directory):

        root = Path(directory)

        if not root.is_dir():
            raise NotADirectoryError(root)

        total = 0

        for path in root.rglob("*"):

            if path.is_symlink():
                continue

            try:

                if path.is_file():

                    total += path.stat().st_size

            except FileNotFoundError:

                continue

        return total

    def enforce(self, directory):

        observed = self.measure_output(directory)

        if observed > self.max_output_bytes:

            raise SuricataOutputLimitExceeded(
                f"Suricata output exceeded budget: "
                f"{observed} > {self.max_output_bytes} bytes"
            )

        return observed
