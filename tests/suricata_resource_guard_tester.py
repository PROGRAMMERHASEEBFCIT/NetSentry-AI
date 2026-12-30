"""Regression tests for Suricata output accounting."""

import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

from ids.suricata_resource_guard import (
    SuricataResourceGuard,
    SuricataOutputLimitExceeded
)


class SuricataResourceGuardTests(unittest.TestCase):

    def setUp(self):

        temporary = TemporaryDirectory()

        self.addCleanup(temporary.cleanup)

        self.root = Path(temporary.name)

        self.guard = SuricataResourceGuard(100)

    def test_empty_directory(self):

        self.assertEqual(
            self.guard.enforce(self.root), 0
        )

    def test_single_file(self):

        (self.root / "test.log").write_bytes(
            b"x" * 40
        )

        self.assertEqual(
            self.guard.enforce(self.root), 40
        )

    def test_multiple_files(self):

        (self.root / "first.log").write_bytes(
            b"x" * 20
        )

        (self.root / "second.log").write_bytes(
            b"x" * 30
        )

        self.assertEqual(
            self.guard.enforce(self.root), 50
        )

    def test_nested_directory(self):

        nested = self.root / "nested"

        nested.mkdir()

        (nested / "eve.json").write_bytes(
            b"x" * 60
        )

        self.assertEqual(
            self.guard.enforce(self.root), 60
        )

    def test_exact_boundary(self):

        (self.root / "test.log").write_bytes(
            b"x" * 100
        )

        self.assertEqual(
            self.guard.enforce(self.root), 100
        )

    def test_excessive_output(self):

        (self.root / "test.log").write_bytes(
            b"x" * 101
        )

        with self.assertRaises(
            SuricataOutputLimitExceeded
        ):

            self.guard.enforce(self.root)

    def test_symbolic_link_ignored(self):

        target = self.root / "target.log"

        target.write_bytes(b"x" * 40)

        link = self.root / "link.log"

        link.symlink_to(target)

        self.assertEqual(
            self.guard.enforce(self.root), 40
        )

    def test_missing_directory(self):

        with self.assertRaises(NotADirectoryError):

            self.guard.enforce(
                self.root / "missing"
            )

    def test_invalid_budget_type(self):

        for value in (True, "100", 1.5, None):

            with self.subTest(value=value):

                with self.assertRaises(TypeError):

                    SuricataResourceGuard(value)

    def test_invalid_budget_value(self):

        for value in (0, -1):

            with self.subTest(value=value):

                with self.assertRaises(ValueError):

                    SuricataResourceGuard(value)


if __name__ == "__main__":
    unittest.main()
