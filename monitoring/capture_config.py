"""Configuration for continuous network capture."""

from dataclasses import dataclass
import re


@dataclass(frozen=True, slots=True)
class CaptureConfig:

    interface: str

    rotation_seconds: int = 5

    file_size_kb: int = 20000

    max_files: int = 10

    def __post_init__(self):

        if not isinstance(self.interface, str):
            raise TypeError(
                "Interface must be a string."
            )

        if not re.fullmatch(
            r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}",
            self.interface
        ):
            raise ValueError(
                "Invalid network interface name."
            )

        self._validate_integer(
            "rotation_seconds",
            self.rotation_seconds,
            1,
            300
        )

        self._validate_integer(
            "file_size_kb",
            self.file_size_kb,
            100,
            100000
        )

        self._validate_integer(
            "max_files",
            self.max_files,
            2,
            100
        )

        if self.storage_budget_kb > 1000000:
            raise ValueError(
                "Capture storage budget exceeds 1 GB."
            )

    @staticmethod
    def _validate_integer(name, value, minimum, maximum):

        if type(value) is not int:
            raise TypeError(
                f"{name} must be an integer."
            )

        if not minimum <= value <= maximum:
            raise ValueError(
                f"{name} must be between "
                f"{minimum} and {maximum}."
            )

    @property
    def storage_budget_kb(self):

        return self.file_size_kb * self.max_files

    @property
    def storage_budget_mb(self):

        return self.storage_budget_kb / 1000
