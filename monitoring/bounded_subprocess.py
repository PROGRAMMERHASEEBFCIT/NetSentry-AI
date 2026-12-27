"""Resource-controlled subprocess output streaming on Linux."""

import os
import selectors
import subprocess

from contextlib import contextmanager
from time import monotonic

from core.resource_limits import (
    ResourceLimits,
    DEFAULT_RESOURCE_LIMITS
)

from core.resource_errors import (
    ResourceLimitExceeded,
    AnalysisTimeoutError,
    SubprocessCleanupError
)


class BoundedSubprocessReader:

    CHUNK_SIZE = 8192

    def __init__(self, limits=None):

        if limits is None:

            limits = DEFAULT_RESOURCE_LIMITS

        if not isinstance(limits, ResourceLimits):

            raise TypeError("Invalid resource limits.")

        self.limits = limits

    @staticmethod
    def _validate_command(command):

        if not isinstance(command, (list, tuple)):

            raise TypeError(
                "Command must be a list or tuple."
            )

        if not command:

            raise ValueError("Command cannot be empty.")

        for argument in command:

            if (
                not isinstance(argument, str)
                or not argument
                or "\x00" in argument
            ):

                raise ValueError(
                    "Invalid command argument."
                )

    def _remaining_time(self, deadline):

        remaining = deadline - monotonic()

        if remaining <= 0:

            raise AnalysisTimeoutError(
                "Subprocess analysis exceeded "
                f"{self.limits.analysis_timeout_seconds} seconds."
            )

        return remaining

    def _cleanup(self, process):

        try:

            if process.poll() is None:

                process.terminate()

                try:

                    process.wait(
                        timeout=self.limits.cleanup_timeout_seconds
                    )

                except subprocess.TimeoutExpired:

                    process.kill()

                    process.wait(
                        timeout=self.limits.cleanup_timeout_seconds
                    )

        except (OSError, subprocess.TimeoutExpired) as error:

            raise SubprocessCleanupError(
                "Unable to clean up analysis subprocess."
            ) from error

        finally:

            for stream in (process.stdout, process.stderr):

                if stream is not None:

                    stream.close()

    @contextmanager
    def open_lines(self, command):

        """Yield an incremental line iterator with owned cleanup."""

        self._validate_command(command)

        process = subprocess.Popen(
            list(command),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
            bufsize=0
        )

        deadline = (
            monotonic()
            + self.limits.analysis_timeout_seconds
        )

        iterator = self._read_lines(process, deadline)

        try:

            yield iterator

        finally:

            try:

                iterator.close()

            finally:

                self._cleanup(process)

    def _read_lines(self, process, deadline):

        output_bytes = 0

        pending = bytearray()

        diagnostics = bytearray()

        with selectors.DefaultSelector() as selector:

            for stream, name in (
                (process.stdout, "stdout"),
                (process.stderr, "stderr")
            ):

                os.set_blocking(stream.fileno(), False)

                selector.register(
                    stream,
                    selectors.EVENT_READ,
                    data=name
                )

            while selector.get_map():

                remaining = self._remaining_time(deadline)

                events = selector.select(
                    timeout=min(remaining, 0.1)
                )

                for key, _ in events:

                    self._remaining_time(deadline)

                    try:

                        chunk = os.read(
                            key.fileobj.fileno(),
                            self.CHUNK_SIZE
                        )

                    except BlockingIOError:

                        continue

                    if not chunk:

                        selector.unregister(key.fileobj)

                        continue

                    if key.data == "stderr":

                        available = (
                            self.limits.max_stderr_bytes
                            - len(diagnostics)
                        )

                        if available > 0:

                            diagnostics.extend(
                                chunk[:available]
                            )

                        continue

                    output_bytes += len(chunk)

                    if output_bytes > self.limits.max_output_bytes:

                        raise ResourceLimitExceeded(
                            "subprocess_output_bytes",
                            self.limits.max_output_bytes,
                            output_bytes
                        )

                    pending.extend(chunk)

                    while True:

                        self._remaining_time(deadline)

                        newline = pending.find(b"\n")

                        if newline < 0:

                            break

                        if newline > self.limits.max_line_bytes:

                            raise ResourceLimitExceeded(
                                "subprocess_line_bytes",
                                self.limits.max_line_bytes,
                                newline
                            )

                        line = bytes(pending[:newline])

                        del pending[:newline + 1]

                        yield line.decode("utf-8").rstrip("\r")

                    if len(pending) > self.limits.max_line_bytes:

                        raise ResourceLimitExceeded(
                            "subprocess_line_bytes",
                            self.limits.max_line_bytes,
                            len(pending)
                        )

            try:

                return_code = process.wait(
                    timeout=self._remaining_time(deadline)
                )

            except subprocess.TimeoutExpired as error:

                raise AnalysisTimeoutError(
                    "Subprocess did not exit before its deadline."
                ) from error

            if return_code != 0:

                message = diagnostics.decode(
                    "utf-8",
                    errors="replace"
                ).strip()

                raise RuntimeError(
                    f"Subprocess failed with code {return_code}: "
                    + message[:500]
                )

            if pending:

                self._remaining_time(deadline)

                yield bytes(pending).decode("utf-8").rstrip("\r")
