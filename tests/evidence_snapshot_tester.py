"""Regression tests for protected evidence snapshots."""

import os
import hashlib
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

from ids.evidence_snapshot import (
    create_evidence_snapshot,
    EvidenceSnapshotError
)


class EvidenceSnapshotTests(unittest.TestCase):

    def setUp(self):

        directory = TemporaryDirectory()

        self.addCleanup(directory.cleanup)

        self.root = Path(directory.name)

        self.source = self.root / "eve.json"

        self.content = b'{"event_type":"stats"}\n'

        self.source.write_bytes(self.content)

    def test_content_preserved(self):

        with create_evidence_snapshot(self.source) as result:

            self.assertEqual(
                result.path.read_bytes(),
                self.content
            )

    def test_hash_correct(self):

        with create_evidence_snapshot(self.source) as result:

            self.assertEqual(
                result.sha256,
                hashlib.sha256(self.content).hexdigest()
            )

    def test_size_correct(self):

        with create_evidence_snapshot(self.source) as result:

            self.assertEqual(
                result.size_bytes,
                len(self.content)
            )

    def test_snapshot_permissions(self):

        with create_evidence_snapshot(self.source) as result:

            self.assertEqual(
                result.path.stat().st_mode & 0o777,
                0o400
            )

    def test_private_directory(self):

        with create_evidence_snapshot(self.source) as result:

            self.assertEqual(
                result.path.parent.stat().st_mode & 0o777,
                0o700
            )

    def test_source_changes_do_not_change_snapshot(self):

        with create_evidence_snapshot(self.source) as result:

            self.source.write_bytes(b"changed")

            self.assertEqual(
                result.path.read_bytes(),
                self.content
            )

    def test_cleanup_after_success(self):

        with create_evidence_snapshot(self.source) as result:

            path = result.path

        self.assertFalse(path.exists())

    def test_cleanup_after_exception(self):

        with self.assertRaises(RuntimeError):

            with create_evidence_snapshot(self.source) as result:

                path = result.path

                raise RuntimeError("Simulated failure")

        self.assertFalse(path.exists())

    def test_oversized_evidence(self):

        with self.assertRaises(EvidenceSnapshotError):

            with create_evidence_snapshot(
                self.source,
                max_bytes=1
            ):

                pass

    def test_missing_evidence(self):

        with self.assertRaises(EvidenceSnapshotError):

            with create_evidence_snapshot(
                self.root / "missing.json"
            ):

                pass

    def test_named_pipe_rejected(self):

        fifo = self.root / "fifo"

        os.mkfifo(fifo)

        with self.assertRaises(EvidenceSnapshotError):

            with create_evidence_snapshot(fifo):

                pass

    def test_directory_rejected(self):

        with self.assertRaises(EvidenceSnapshotError):

            with create_evidence_snapshot(self.root):

                pass

    def test_invalid_limits(self):

        for limit in (0, -1, True, 1.5, 1024**3 + 1):

            with self.subTest(limit=limit):

                with self.assertRaises(ValueError):

                    with create_evidence_snapshot(
                        self.source,
                        max_bytes=limit
                    ):

                        pass

    def test_exact_size_limit(self):

        with create_evidence_snapshot(
            self.source,
            max_bytes=len(self.content)
        ) as result:

            self.assertEqual(
                result.size_bytes,
                len(self.content)
            )

    def test_empty_evidence_snapshot(self):

        self.source.write_bytes(b"")

        with create_evidence_snapshot(self.source) as result:

            self.assertEqual(result.size_bytes, 0)

            self.assertEqual(
                result.sha256,
                hashlib.sha256(b"").hexdigest()
            )


if __name__ == "__main__":

    unittest.main(verbosity=2)
