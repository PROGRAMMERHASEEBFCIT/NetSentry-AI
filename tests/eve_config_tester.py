"""Regression tests for EVE ingestion configuration."""

import unittest

from dataclasses import FrozenInstanceError

from ids.eve_config import EveReaderConfig


class EveConfigTests(unittest.TestCase):

    def test_defaults(self):
        config = EveReaderConfig()
        self.assertEqual(config.max_file_bytes, 64 * 1024**2)
        self.assertEqual(config.max_line_bytes, 1024**2)
        self.assertEqual(config.max_events, 100_000)
        self.assertEqual(config.max_error_samples, 100)

    def test_custom_configuration(self):
        config = EveReaderConfig(
            max_file_bytes=4096,
            max_line_bytes=1024,
            max_events=50,
            max_error_samples=5
        )
        self.assertEqual(config.max_events, 50)

    def test_immutable(self):
        config = EveReaderConfig()
        with self.assertRaises(FrozenInstanceError):
            config.max_events = 10

    def test_invalid_file_size(self):
        with self.assertRaises(ValueError):
            EveReaderConfig(max_file_bytes=0)

    def test_invalid_line_size(self):
        with self.assertRaises(ValueError):
            EveReaderConfig(max_line_bytes=0)

    def test_invalid_event_count(self):
        with self.assertRaises(ValueError):
            EveReaderConfig(max_events=0)

    def test_boolean_rejected(self):
        with self.assertRaises(TypeError):
            EveReaderConfig(max_events=True)

    def test_string_rejected(self):
        with self.assertRaises(TypeError):
            EveReaderConfig(max_events="100")

    def test_negative_error_capacity(self):
        with self.assertRaises(ValueError):
            EveReaderConfig(max_error_samples=-1)

    def test_excessive_error_capacity(self):
        with self.assertRaises(ValueError):
            EveReaderConfig(max_error_samples=1001)

    def test_inconsistent_byte_limits(self):
        with self.assertRaises(ValueError):
            EveReaderConfig(
                max_file_bytes=100,
                max_line_bytes=101
            )

    def test_zero_error_retention(self):
        config = EveReaderConfig(max_error_samples=0)
        self.assertEqual(config.max_error_samples, 0)

    def test_excessive_event_limit(self):
        with self.assertRaises(ValueError):
            EveReaderConfig(max_events=1_000_001)


if __name__ == "__main__":
    unittest.main()
