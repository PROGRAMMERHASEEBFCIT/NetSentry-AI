"""Controller for continuous network packet capture."""

import os
import shutil
import socket

from pathlib import Path
from threading import Lock
from uuid import uuid4

from monitoring.capture_config import CaptureConfig
from monitoring.process_manager import ManagedProcess
from core.time_utils import utc_now


PROJECT_ROOT = Path(__file__).resolve().parent.parent

CAPTURE_ROOT = (
    PROJECT_ROOT / "network_capture" / "continuous"
)


class ContinuousCaptureController:

    def __init__(self):

        self._process = ManagedProcess()
        self._lock = Lock()

        self._config = None
        self._session_id = None
        self._session_directory = None
        self._started_at = None

    @staticmethod
    def _validate_interface(interface):

        if interface == "any":
            raise ValueError(
                "Capture must use a specific interface."
            )

        try:
            socket.if_nametoindex(interface)

        except OSError as error:
            raise ValueError(
                f"Network interface does not exist: "
                f"{interface}"
            ) from error

    @staticmethod
    def _find_dumpcap():

        executable = shutil.which("dumpcap")

        if executable is None:
            raise RuntimeError(
                "Dumpcap executable was not found."
            )

        return executable

    @staticmethod
    def _create_session_directory():

        if CAPTURE_ROOT.is_symlink():
            raise RuntimeError(
                "Capture root must not be a symbolic link."
            )

        CAPTURE_ROOT.mkdir(
            parents=True,
            exist_ok=True,
            mode=0o700
        )

        CAPTURE_ROOT.chmod(0o700)

        session_id = uuid4().hex

        directory = (
            CAPTURE_ROOT / f"run_{session_id}"
        )

        directory.mkdir(
            mode=0o700,
            exist_ok=False
        )

        return session_id, directory

    @staticmethod
    def _build_command(
        executable,
        config,
        directory
    ):

        return [
            executable,
            "-i",
            config.interface,
            "-p",
            "-b",
            f"duration:{config.rotation_seconds}",
            "-b",
            f"filesize:{config.file_size_kb}",
            "-b",
            f"files:{config.max_files}",
            "-w",
            str(directory / "capture.pcapng")
        ]

    def start(self, config):

        if not isinstance(config, CaptureConfig):
            raise TypeError(
                "Expected a CaptureConfig object."
            )

        if os.geteuid() == 0:
            raise RuntimeError(
                "Continuous capture must not run as root."
            )

        with self._lock:

            if self._process.is_running():
                raise RuntimeError(
                    "Continuous capture is already running."
                )

            self._validate_interface(
                config.interface
            )

            executable = self._find_dumpcap()

            session_id, directory = (
                self._create_session_directory()
            )

            command = self._build_command(
                executable,
                config,
                directory
            )

            started_at = utc_now()

            try:
                pid = self._process.start(command)

            except Exception:

                if not any(directory.iterdir()):
                    directory.rmdir()

                raise

            self._config = config
            self._session_id = session_id
            self._session_directory = directory
            self._started_at = started_at

            return {
                "session_id": session_id,
                "interface": config.interface,
                "pid": pid,
                "capture_directory": str(directory),
                "started_at": self._started_at
            }

    def stop(self, timeout=5):

        with self._lock:
            return self._process.stop(timeout)

    def is_running(self):

        with self._lock:
            return self._process.is_running()

    def statistics(self):

        with self._lock:

            process_stats = (
                self._process.statistics()
            )

            file_count = 0
            storage_bytes = 0

            if self._session_directory is not None:

                for path in self._session_directory.glob(
                    "*.pcapng"
                ):

                    try:
                        if path.is_symlink():
                            continue

                        if path.is_file():
                            storage_bytes += (
                                path.stat().st_size
                            )

                            file_count += 1

                    except FileNotFoundError:
                        # Dumpcap may remove a file
                        # while rotation is occurring.
                        continue

            return {
                "session_id": self._session_id,
                "interface": (
                    self._config.interface
                    if self._config is not None
                    else None
                ),
                "started_at": self._started_at,
                "capture_directory": (
                    str(self._session_directory)
                    if self._session_directory is not None
                    else None
                ),
                "file_count": file_count,
                "storage_bytes": storage_bytes,
                "storage_budget_kb": (
                    self._config.storage_budget_kb
                    if self._config is not None
                    else 0
                ),
                **process_stats
            }
