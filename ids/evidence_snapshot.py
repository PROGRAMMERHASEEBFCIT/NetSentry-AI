"""Resource-bounded private snapshots of IDS evidence."""

import hashlib
import os
import stat

from pathlib import Path
from contextlib import contextmanager
from dataclasses import dataclass
from tempfile import TemporaryDirectory


class EvidenceSnapshotError(RuntimeError):
    """Evidence snapshot creation failed."""


@dataclass(frozen=True, slots=True)
class EvidenceSnapshot:

    path: Path

    sha256: str

    size_bytes: int


@contextmanager
def create_evidence_snapshot(
    file_path,
    max_bytes=64 * 1024 * 1024
):
    """Create and clean up a bounded evidence snapshot."""

    if (
        type(max_bytes) is not int
        or not 1 <= max_bytes <= 1024**3
    ):

        raise ValueError(
            "Invalid evidence size limit."
        )

    source_path = Path(file_path).expanduser()

    digest = hashlib.sha256()

    total_bytes = 0

    with TemporaryDirectory(
        prefix="netsentry_evidence_"
    ) as directory:

        snapshot_path = Path(directory) / "eve.json"

        try:

            descriptor = os.open(
                source_path,
                os.O_RDONLY | os.O_NONBLOCK
            )

            with os.fdopen(descriptor, "rb") as source:

                before = os.fstat(source.fileno())

                if not stat.S_ISREG(before.st_mode):

                    raise EvidenceSnapshotError(
                        "Evidence must be a regular file."
                    )

                if before.st_size > max_bytes:

                    raise EvidenceSnapshotError(
                        "Evidence exceeds size limit."
                    )

                with snapshot_path.open("xb") as target:

                    snapshot_path.chmod(0o600)

                    while True:

                        chunk = source.read(
                            min(
                                65536,
                                max_bytes - total_bytes + 1
                            )
                        )

                        if not chunk:
                            break

                        total_bytes += len(chunk)

                        if total_bytes > max_bytes:

                            raise EvidenceSnapshotError(
                                "Evidence exceeds size limit."
                            )

                        digest.update(chunk)

                        target.write(chunk)

                after = os.fstat(source.fileno())

                if (
                    before.st_size != after.st_size
                    or before.st_mtime_ns != after.st_mtime_ns
                    or before.st_ctime_ns != after.st_ctime_ns
                    or total_bytes != before.st_size
                ):

                    raise EvidenceSnapshotError(
                        "Evidence changed during snapshot creation."
                    )

        except OSError as error:

            raise EvidenceSnapshotError(
                "Unable to create evidence snapshot."
            ) from error

        snapshot_path.chmod(0o400)

        yield EvidenceSnapshot(
            path=snapshot_path,
            sha256=digest.hexdigest(),
            size_bytes=total_bytes
        )
