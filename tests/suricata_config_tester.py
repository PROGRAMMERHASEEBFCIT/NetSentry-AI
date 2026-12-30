"""Regression tests for Suricata configuration."""

import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from dataclasses import FrozenInstanceError

from ids.suricata_config import SuricataConfig


class SuricataConfigTests(unittest.TestCase):

    def setUp(self):

        temporary = TemporaryDirectory()

        self.addCleanup(temporary.cleanup)

        self.root = Path(temporary.name)

        self.config = SuricataConfig()

    def test_defaults(self):

        self.assertEqual(
            self.config.timeout_seconds, 120
        )

        self.assertEqual(
            self.config.max_capture_bytes,
            100 * 1024**2
        )

        self.assertEqual(
            self.config.max_output_bytes,
            64 * 1024**2
        )

    def test_configuration_immutable(self):

        with self.assertRaises(FrozenInstanceError):

            self.config.timeout_seconds = 10

    def test_path_conversion(self):

        config = SuricataConfig(
            config_path="example.yaml"
        )

        self.assertIsInstance(
            config.config_path, Path
        )

    def test_invalid_timeout_values(self):

        for value in (0, -1, 601, True, "120", 1.5):

            with self.subTest(value=value):

                with self.assertRaises(
                    (TypeError, ValueError)
                ):

                    SuricataConfig(
                        timeout_seconds=value
                    )

    def test_invalid_capture_limits(self):

        for value in (0, -1, True, "100", 2**31):

            with self.subTest(value=value):

                with self.assertRaises(
                    (TypeError, ValueError)
                ):

                    SuricataConfig(
                        max_capture_bytes=value
                    )

    def test_invalid_output_limits(self):

        for value in (0, -1, True, "100", 2**31):

            with self.subTest(value=value):

                with self.assertRaises(
                    (TypeError, ValueError)
                ):

                    SuricataConfig(
                        max_output_bytes=value
                    )

    def test_invalid_paths(self):

        for name in (
            "config_path",
            "rules_path",
            "runtime_directory"
        ):

            for value in ("", "   ", None, 123):

                with self.subTest(
                    name=name, value=value
                ):

                    with self.assertRaises(
                        (TypeError, ValueError)
                    ):

                        SuricataConfig(
                            **{name: value}
                        )

    def test_valid_pcap(self):

        path = self.root / "sample.pcap"

        path.write_bytes(b"test")

        self.assertEqual(
            self.config.validate_capture(path),
            path.resolve()
        )

    def test_valid_pcapng(self):

        path = self.root / "sample.pcapng"

        path.write_bytes(b"test")

        self.assertEqual(
            self.config.validate_capture(path),
            path.resolve()
        )

    def test_missing_capture(self):

        with self.assertRaises(FileNotFoundError):

            self.config.validate_capture(
                self.root / "missing.pcap"
            )

    def test_empty_capture(self):

        path = self.root / "empty.pcap"

        path.touch()

        with self.assertRaises(ValueError):

            self.config.validate_capture(path)

    def test_invalid_extension(self):

        path = self.root / "sample.txt"

        path.write_text("test")

        with self.assertRaises(ValueError):

            self.config.validate_capture(path)

    def test_oversized_capture(self):

        path = self.root / "large.pcap"

        path.write_bytes(b"x" * 101)

        config = SuricataConfig(
            max_capture_bytes=100
        )

        with self.assertRaises(ValueError):

            config.validate_capture(path)

    def test_exact_capture_boundary(self):

        path = self.root / "boundary.pcap"

        path.write_bytes(b"x" * 100)

        config = SuricataConfig(
            max_capture_bytes=100
        )

        self.assertEqual(
            config.validate_capture(path),
            path.resolve()
        )

    def test_directory_rejected(self):

        path = self.root / "directory.pcap"

        path.mkdir()

        with self.assertRaises(FileNotFoundError):

            self.config.validate_capture(path)


if __name__ == "__main__":
    unittest.main()
