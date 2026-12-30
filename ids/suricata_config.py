"""Validated configuration for NetSentry Suricata integration."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class SuricataConfig:

    config_path: Path = Path(
        "/etc/suricata/suricata.yaml"
    )

    rules_path: Path = Path(
        "/var/lib/suricata/rules/suricata.rules"
    )

    runtime_directory: Path = Path(
        "network_capture/suricata"
    )

    timeout_seconds: int = 120

    max_capture_bytes: int = 100 * 1024 * 1024

    max_output_bytes: int = 64 * 1024 * 1024


    def __post_init__(self):

        for name in (
            "config_path",
            "rules_path",
            "runtime_directory"
        ):

            value = getattr(self, name)

            if not isinstance(value, (str, Path)):
                raise TypeError(
                    f"{name} must be a string or Path"
                )

            if isinstance(value, str) and not value.strip():
                raise ValueError(
                    f"{name} cannot be empty"
                )

            object.__setattr__(
                self,
                name,
                Path(value).expanduser()
            )

        if type(self.timeout_seconds) is not int:
            raise TypeError(
                "timeout_seconds must be an integer"
            )

        if not 1 <= self.timeout_seconds <= 600:
            raise ValueError(
                "timeout_seconds must be between 1 and 600"
            )

        if type(self.max_capture_bytes) is not int:
            raise TypeError(
                "max_capture_bytes must be an integer"
            )

        if not 1 <= self.max_capture_bytes <= 1024**3:
            raise ValueError(
                "Capture limit must be between 1 byte and 1 GiB"
            )

        if type(self.max_output_bytes) is not int:
            raise TypeError(
                "max_output_bytes must be an integer"
            )

        if not 1 <= self.max_output_bytes <= 1024**3:
            raise ValueError(
                "Output limit must be between 1 byte and 1 GiB"
            )

    def validate_capture(self, capture_path):

        path = Path(capture_path).expanduser().resolve()

        if path.suffix.lower() not in (
            ".pcap",
            ".pcapng"
        ):
            raise ValueError(
                "Unsupported capture file extension"
            )

        if not path.is_file():
            raise FileNotFoundError(
                "Capture file does not exist"
            )

        size = path.stat().st_size

        if size == 0:
            raise ValueError(
                "Capture file is empty"
            )

        if size > self.max_capture_bytes:
            raise ValueError(
                "Capture exceeds configured size limit"
            )

        return path
