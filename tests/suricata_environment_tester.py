"""Regression tests for Suricata environment discovery."""

import subprocess
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ids.suricata_environment import (
    SuricataEnvironmentDetector
)


class SuricataEnvironmentTests(unittest.TestCase):

    def setUp(self):

        temporary = TemporaryDirectory()

        self.addCleanup(temporary.cleanup)

        self.root = Path(temporary.name)

        self.config = self.root / "suricata.yaml"
        self.rules = self.root / "suricata.rules"

        self.config.write_text("test configuration")
        self.rules.write_text("test rules")

        self.detector = SuricataEnvironmentDetector(
            self.config,
            self.rules
        )

    def discover(
        self,
        stdout="This is Suricata version 8.0.3 RELEASE",
        stderr="",
        returncode=0
    ):

        with patch(
            "ids.suricata_environment.shutil.which",
            return_value="/usr/bin/suricata"
        ), patch(
            "ids.suricata_environment.subprocess.run",
            return_value=subprocess.CompletedProcess(
                ["suricata", "-V"],
                returncode,
                stdout,
                stderr
            )
        ):

            return self.detector.detect()

    def test_valid_environment(self):

        result = self.discover()

        self.assertTrue(result.available)
        self.assertTrue(result.ready)
        self.assertEqual(result.version, "8.0.3")
        self.assertIsNone(result.error)

    def test_missing_executable(self):

        with patch(
            "ids.suricata_environment.shutil.which",
            return_value=None
        ):

            result = self.detector.detect()

        self.assertFalse(result.available)
        self.assertFalse(result.ready)

    def test_missing_configuration(self):

        self.config.unlink()

        result = self.discover()

        self.assertTrue(result.available)
        self.assertFalse(result.config_available)
        self.assertFalse(result.ready)

    def test_missing_rules(self):

        self.rules.unlink()

        result = self.discover()

        self.assertFalse(result.rules_available)
        self.assertFalse(result.ready)

    def test_empty_configuration(self):

        self.config.write_text("")

        self.assertFalse(
            self.discover().config_available
        )

    def test_empty_rules(self):

        self.rules.write_text("")

        self.assertFalse(
            self.discover().rules_available
        )

    def test_invalid_version(self):

        result = self.discover(stdout="Unknown output")

        self.assertFalse(result.available)

    def test_version_from_stderr(self):

        result = self.discover(
            stdout="",
            stderr="Suricata 8.1.0"
        )

        self.assertEqual(result.version, "8.1.0")

    def test_failed_version_command(self):

        result = self.discover(returncode=1)

        self.assertFalse(result.available)

    def test_version_timeout(self):

        with patch(
            "ids.suricata_environment.shutil.which",
            return_value="/usr/bin/suricata"
        ), patch(
            "ids.suricata_environment.subprocess.run",
            side_effect=subprocess.TimeoutExpired(
                "suricata", 5
            )
        ):

            result = self.detector.detect()

        self.assertFalse(result.available)
        self.assertIn("timed out", result.error)

    def test_execution_error(self):

        with patch(
            "ids.suricata_environment.shutil.which",
            return_value="/usr/bin/suricata"
        ), patch(
            "ids.suricata_environment.subprocess.run",
            side_effect=OSError("Test failure")
        ):

            result = self.detector.detect()

        self.assertFalse(result.available)


if __name__ == "__main__":
    unittest.main()
