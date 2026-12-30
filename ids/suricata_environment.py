"""Discover and verify the local Suricata IDS environment."""

import re
import shutil
import subprocess

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class SuricataEnvironment:

    available: bool
    executable: str | None
    version: str | None
    config_path: Path
    rules_path: Path
    config_available: bool
    rules_available: bool
    error: str | None = None

    @property
    def ready(self) -> bool:

        return (
            self.available
            and self.config_available
            and self.rules_available
        )


class SuricataEnvironmentDetector:

    VERSION_PATTERN = re.compile(
        r"\bSuricata(?:\s+version)?\s+"
        r"(\d+\.\d+\.\d+)",
        re.IGNORECASE
    )

    def __init__(
        self,
        config_path="/etc/suricata/suricata.yaml",
        rules_path="/var/lib/suricata/rules/suricata.rules"
    ):

        self.config_path = Path(config_path)
        self.rules_path = Path(rules_path)

    @staticmethod
    def _readable_file(path):

        try:
            with path.open("rb") as file:
                return bool(file.read(1))

        except OSError:
            return False

    def detect(self) -> SuricataEnvironment:

        executable = shutil.which("suricata")

        config_available = self._readable_file(
            self.config_path
        )

        rules_available = self._readable_file(
            self.rules_path
        )

        def result(available, version=None, error=None):

            return SuricataEnvironment(
                available=available,
                executable=executable,
                version=version,
                config_path=self.config_path,
                rules_path=self.rules_path,
                config_available=config_available,
                rules_available=rules_available,
                error=error
            )

        if executable is None:

            return result(
                False,
                error="Suricata executable not found"
            )

        try:

            completed = subprocess.run(
                [executable, "-V"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=5,
                check=False
            )

        except subprocess.TimeoutExpired:

            return result(
                False,
                error="Suricata version check timed out"
            )

        except OSError:

            return result(
                False,
                error="Unable to execute Suricata"
            )

        if completed.returncode != 0:

            return result(
                False,
                error="Suricata version check failed"
            )

        output = (
            completed.stdout
            + "\n"
            + completed.stderr
        )

        match = self.VERSION_PATTERN.search(output)

        if match is None:

            return result(
                False,
                error="Unrecognized Suricata version"
            )

        return result(
            True,
            version=match.group(1)
        )
