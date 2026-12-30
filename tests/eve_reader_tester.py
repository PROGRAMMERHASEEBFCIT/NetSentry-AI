"""Regression tests for resource-bounded EVE ingestion."""

import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

from ids.eve_config import EveReaderConfig

from ids.eve_reader import (
    EveReader,
    EveReadError,
    EveResourceLimitExceeded
)


class EveReaderTests(unittest.TestCase):

    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "eve.json"

    def read(self, data, config=None):
        self.path.write_bytes(data)
        reader = EveReader(config)
        records = list(reader.read(self.path))
        return reader, records

    def test_valid_events(self):
        reader, records = self.read(b'{}\n{}\n')
        self.assertEqual(len(records), 2)
        self.assertTrue(reader.statistics.completed)

    def test_line_references(self):
        _, records = self.read(b'{}\n\n{}\n')
        self.assertEqual(
            [record.line_number for record in records],
            [1, 3]
        )

    def test_empty_file(self):
        reader, records = self.read(b'')
        self.assertEqual(records, [])
        self.assertTrue(reader.statistics.completed)

    def test_no_final_newline(self):
        _, records = self.read(b'{}')
        self.assertEqual(len(records), 1)

    def test_blank_lines(self):
        reader, _ = self.read(b'\n \n{}\n')
        self.assertEqual(reader.statistics.blank_lines, 2)

    def test_malformed_json(self):
        reader, records = self.read(b'broken\n{}\n')
        self.assertEqual(len(records), 1)
        self.assertEqual(reader.statistics.malformed_events, 1)

    def test_invalid_utf8(self):
        reader, records = self.read(b'\xff\n')
        self.assertEqual(records, [])
        self.assertEqual(reader.statistics.malformed_events, 1)

    def test_non_object_json(self):
        reader, records = self.read(b'[]\n123\nnull\n')
        self.assertEqual(records, [])
        self.assertEqual(reader.statistics.malformed_events, 3)

    def test_duplicate_keys(self):
        reader, records = self.read(b'{"x":1,"x":2}\n')
        self.assertEqual(records, [])
        self.assertEqual(reader.statistics.malformed_events, 1)

    def test_nonstandard_constant(self):
        reader, records = self.read(b'{"x":NaN}\n')
        self.assertEqual(records, [])
        self.assertEqual(reader.statistics.malformed_events, 1)

    def test_infinite_float(self):
        reader, records = self.read(b'{"x":1e999}\n')
        self.assertEqual(records, [])
        self.assertEqual(reader.statistics.malformed_events, 1)

    def test_finite_float(self):
        _, records = self.read(b'{"x":1.25}\n')
        self.assertEqual(records[0].event["x"], 1.25)

    def test_file_limit(self):
        config = EveReaderConfig(
            max_file_bytes=10,
            max_line_bytes=5
        )
        with self.assertRaises(EveResourceLimitExceeded):
            self.read(b'x' * 11, config)

    def test_line_limit(self):
        config = EveReaderConfig(
            max_file_bytes=100,
            max_line_bytes=10
        )
        with self.assertRaises(EveResourceLimitExceeded):
            self.read(b'x' * 11, config)

    def test_event_limit(self):
        config = EveReaderConfig(max_events=2)
        with self.assertRaises(EveResourceLimitExceeded):
            self.read(b'{}\n' * 3, config)

    def test_malformed_lines_count_toward_limit(self):
        config = EveReaderConfig(max_events=2)
        with self.assertRaises(EveResourceLimitExceeded):
            self.read(b'broken\n' * 3, config)

    def test_blank_lines_count_toward_limit(self):
        config = EveReaderConfig(max_events=2)
        with self.assertRaises(EveResourceLimitExceeded):
            self.read(b'\n' * 3, config)

    def test_exact_boundaries(self):
        config = EveReaderConfig(
            max_file_bytes=6,
            max_line_bytes=3,
            max_events=2
        )
        reader, records = self.read(b'{}\n{}\n', config)
        self.assertEqual(len(records), 2)
        self.assertTrue(reader.statistics.completed)

    def test_error_retention_limit(self):
        config = EveReaderConfig(max_error_samples=2)
        reader, _ = self.read(b'broken\n' * 10, config)
        self.assertEqual(reader.statistics.malformed_events, 10)
        self.assertEqual(len(reader.statistics.errors), 2)

    def test_zero_error_retention(self):
        config = EveReaderConfig(max_error_samples=0)
        reader, _ = self.read(b'broken\n', config)
        self.assertEqual(reader.statistics.malformed_events, 1)
        self.assertEqual(reader.statistics.errors, [])

    def test_missing_file(self):
        reader = EveReader()
        with self.assertRaises(EveReadError):
            list(reader.read(self.path))

    def test_directory_rejected(self):
        reader = EveReader()
        with self.assertRaises(EveReadError):
            list(reader.read(self.directory.name))

    def test_byte_accounting(self):
        data = b'{}\n\nbroken\n'
        reader, _ = self.read(data)
        self.assertEqual(reader.statistics.bytes_read, len(data))

    def test_reader_reuse(self):
        reader, _ = self.read(b'{}\n')
        list(reader.read(self.path))
        self.assertEqual(reader.statistics.valid_events, 1)

    def test_interrupted_session(self):
        self.path.write_bytes(b'{}\n{}\n')
        reader = EveReader()
        stream = reader.read(self.path)
        try:
            next(stream)
        finally:
            stream.close()
        self.assertFalse(reader.statistics.completed)

    def test_overlapping_sessions(self):
        self.path.write_bytes(b'{}\n{}\n')
        reader = EveReader()
        stream = reader.read(self.path)
        try:
            next(stream)
            with self.assertRaises(EveReadError):
                next(reader.read(self.path))
        finally:
            stream.close()

    def test_recovery_after_interruption(self):
        self.path.write_bytes(b'{}\n{}\n')
        reader = EveReader()
        stream = reader.read(self.path)
        try:
            next(stream)
        finally:
            stream.close()
        self.assertEqual(len(list(reader.read(self.path))), 2)


if __name__ == "__main__":
    unittest.main()
