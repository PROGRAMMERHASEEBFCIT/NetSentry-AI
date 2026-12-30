"""Controlled offline execution of the Suricata IDS engine."""

import os
import subprocess
import tempfile
import time

from dataclasses import dataclass
from pathlib import Path

from ids.suricata_config import SuricataConfig
from ids.suricata_environment import SuricataEnvironmentDetector

from ids.suricata_resource_guard import (
    SuricataResourceGuard,
    SuricataOutputLimitExceeded
)



class SuricataExecutionError(RuntimeError):
    """Raised when Suricata cannot complete an analysis."""


@dataclass(frozen=True, slots=True)
class SuricataResult:

    capture_path: Path
    output_directory: Path
    eve_path: Path
    engine_version: str
    return_code: int
    duration_seconds: float


class SuricataRunner:

    def __init__(self, config=None):

        self.config = (
            config if config is not None
            else SuricataConfig()
        )

        if not isinstance(self.config, SuricataConfig):
            raise TypeError(
                "config must be a SuricataConfig instance"
            )

        self.detector = SuricataEnvironmentDetector(
            config_path=self.config.config_path,
            rules_path=self.config.rules_path
        )

    def analyze(self, capture_path, custom_rules=None):

        if os.geteuid() == 0:
            raise SuricataExecutionError(
                "NetSentry IDS must not run as root"
            )

        capture = self.config.validate_capture(
            capture_path
        )

        environment = self.detector.detect()

        if not environment.available:
            raise SuricataExecutionError(
                environment.error or "Suricata unavailable"
            )

        if not environment.config_available:
            raise SuricataExecutionError(
                "Suricata configuration unavailable"
            )

        if custom_rules is None:

            if not environment.rules_available:
                raise SuricataExecutionError(
                    "Suricata ruleset unavailable"
                )

            rules = self.config.rules_path.resolve()

        else:

            rules = Path(
                custom_rules
            ).expanduser().resolve()

            if rules.suffix.lower() != ".rules":
                raise ValueError(
                    "Custom rules must use .rules extension"
                )

            if not rules.is_file():
                raise FileNotFoundError(
                    "Custom rules file not found"
                )

            if rules.stat().st_size == 0:
                raise ValueError(
                    "Custom rules file is empty"
                )

        runtime = (
            self.config.runtime_directory.resolve()
        )

        runtime.mkdir(
            mode=0o700,
            parents=True,
            exist_ok=True
        )

        output = Path(
            tempfile.mkdtemp(
                prefix="run_",
                dir=runtime
            )
        )

        command = [
            environment.executable,
            "-c",
            str(self.config.config_path.resolve()),
            "-r",
            str(capture),
            "-S",
            str(rules),
            "-l",
            str(output),
            "--runmode",
            "single"
        ]

        guard = SuricataResourceGuard(
            self.config.max_output_bytes
        )

        started = time.monotonic()

        deadline = (
            started + self.config.timeout_seconds
        )

        process = None

        try:

            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            while True:

                guard.enforce(output)

                return_code = process.poll()

                if return_code is not None:
                    break

                remaining = deadline - time.monotonic()

                if remaining <= 0:

                    raise SuricataExecutionError(
                        "Suricata analysis exceeded "
                        "execution timeout"
                    )

                time.sleep(min(0.25, remaining))

            guard.enforce(output)

        except SuricataOutputLimitExceeded as error:

            raise SuricataExecutionError(
                str(error)
            ) from error

        except OSError as error:

            raise SuricataExecutionError(
                "Suricata execution or output access failed"
            ) from error

        finally:

            if process is not None:

                if process.poll() is None:

                    process.terminate()

                    try:

                        process.wait(timeout=3)

                    except subprocess.TimeoutExpired:

                        process.kill()
                        process.wait(timeout=3)

                else:

                    process.wait()

        duration = time.monotonic() - started

        if return_code != 0:

            raise SuricataExecutionError(
                f"Suricata exited with code "
                f"{return_code}. "
                f"Inspect logs in {output}"
            )

        eve = output / "eve.json"

        if not eve.is_file():

            raise SuricataExecutionError(
                "Suricata did not generate EVE JSON"
            )

        return SuricataResult(
            capture_path=capture,
            output_directory=output,
            eve_path=eve,
            engine_version=environment.version,
            return_code=return_code,
            duration_seconds=duration
        )
