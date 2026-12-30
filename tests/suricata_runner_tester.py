"""Regression tests for the Suricata execution lifecycle."""

import sys
import subprocess
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ids.suricata_config import SuricataConfig

from ids.suricata_environment import (
    SuricataEnvironment
)

from ids.suricata_runner import (
    SuricataRunner,
    SuricataExecutionError
)


class SuricataRunnerTests(unittest.TestCase):

    def setUp(self):

        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)

        self.root = Path(temporary.name)

        self.capture = self.root / "sample.pcap"
        self.capture.write_bytes(b"test capture")

        self.config_path = self.root / "suricata.yaml"
        self.config_path.write_text("test configuration")

        self.rules = self.root / "suricata.rules"
        self.rules.write_text("test rules")

        self.config = SuricataConfig(
            config_path=self.config_path,
            rules_path=self.rules,
            runtime_directory=self.root / "runtime",
            timeout_seconds=2
        )

        self.runner = SuricataRunner(self.config)

        self.environment = SuricataEnvironment(
            available=True,
            executable="/usr/bin/suricata",
            version="8.0.3",
            config_path=self.config_path,
            rules_path=self.rules,
            config_available=True,
            rules_available=True
        )

        detector_patch = patch.object(
            self.runner.detector,
            "detect",
            return_value=self.environment
        )

        self.detector = detector_patch.start()

        self.addCleanup(detector_patch.stop)

        root_patch = patch(
            "ids.suricata_runner.os.geteuid",
            return_value=1000
        )

        root_patch.start()

        self.addCleanup(root_patch.stop)

        self.real_popen = subprocess.Popen

        self.processes = []

    def launch_fake_engine(self, code):

        def launch(command, **kwargs):

            output = command[
                command.index("-l") + 1
            ]

            process = self.real_popen(
                [
                    sys.executable,
                    "-c",
                    code,
                    output
                ],
                **kwargs
            )

            self.processes.append(process)

            return process

        return patch(
            "ids.suricata_runner.subprocess.Popen",
            side_effect=launch
        )

    def successful_engine(self):

        return self.launch_fake_engine(
            "import sys; "
            "from pathlib import Path; "
            "(Path(sys.argv[1]) / 'eve.json')"
            ".write_text('{}\\n')"
        )

    def test_invalid_configuration_type(self):

        with self.assertRaises(TypeError):

            SuricataRunner("invalid")

    def test_successful_execution(self):

        with self.successful_engine():

            result = self.runner.analyze(self.capture)

        self.assertEqual(result.return_code, 0)
        self.assertEqual(result.engine_version, "8.0.3")
        self.assertTrue(result.eve_path.is_file())

    def test_execution_isolation(self):

        with self.successful_engine():

            first = self.runner.analyze(self.capture)

            second = self.runner.analyze(self.capture)

        self.assertNotEqual(
            first.output_directory,
            second.output_directory
        )

        self.assertTrue(first.eve_path.is_file())
        self.assertTrue(second.eve_path.is_file())

    def test_root_execution_rejected(self):

        with patch(
            "ids.suricata_runner.os.geteuid",
            return_value=0
        ):

            with self.assertRaisesRegex(
                SuricataExecutionError,
                "must not run as root"
            ):

                self.runner.analyze(self.capture)

    def test_missing_capture(self):

        with self.assertRaises(FileNotFoundError):

            self.runner.analyze(
                self.root / "missing.pcap"
            )

    def test_missing_custom_rules(self):

        with self.assertRaises(FileNotFoundError):

            self.runner.analyze(
                self.capture,
                custom_rules=self.root / "missing.rules"
            )

    def test_invalid_custom_rule_extension(self):

        with self.assertRaises(ValueError):

            self.runner.analyze(
                self.capture,
                custom_rules=self.root / "invalid.txt"
            )

    def test_empty_custom_rules(self):

        rules = self.root / "empty.rules"

        rules.touch()

        with self.assertRaises(ValueError):

            self.runner.analyze(
                self.capture,
                custom_rules=rules
            )

    def test_custom_rules_execution(self):

        with self.successful_engine() as launch:

            self.runner.analyze(
                self.capture,
                custom_rules=self.rules
            )

        command = launch.call_args.args[0]

        self.assertEqual(
            command[command.index("-S") + 1],
            str(self.rules.resolve())
        )

    def test_engine_failure(self):

        with self.launch_fake_engine(
            "import sys; sys.exit(7)"
        ):

            with self.assertRaisesRegex(
                SuricataExecutionError,
                "exited with code 7"
            ):

                self.runner.analyze(self.capture)

    def test_missing_eve_output(self):

        with self.launch_fake_engine("pass"):

            with self.assertRaisesRegex(
                SuricataExecutionError,
                "did not generate EVE JSON"
            ):

                self.runner.analyze(self.capture)

    def test_execution_os_error(self):

        with patch(
            "ids.suricata_runner.subprocess.Popen",
            side_effect=OSError("Test failure")
        ):

            with self.assertRaises(
                SuricataExecutionError
            ):

                self.runner.analyze(self.capture)

    def test_timeout_cleanup(self):

        with self.launch_fake_engine(
            "import time; time.sleep(30)"
        ):

            with self.assertRaisesRegex(
                SuricataExecutionError,
                "timeout"
            ):

                self.runner.analyze(self.capture)

        self.assertEqual(len(self.processes), 1)

        self.assertIsNotNone(
            self.processes[0].poll()
        )

    def test_output_budget_rejection(self):

        from dataclasses import replace

        self.runner.config = replace(
            self.config,
            max_output_bytes=100
        )

        code = (
            "import sys, time; "
            "from pathlib import Path; "
            "(Path(sys.argv[1]) / 'eve.json')"
            ".write_bytes(b'x' * 101); "
            "time.sleep(30)"
        )

        with self.launch_fake_engine(code):

            with self.assertRaisesRegex(
                SuricataExecutionError,
                "exceeded budget"
            ):

                self.runner.analyze(self.capture)

        self.assertIsNotNone(
            self.processes[0].poll()
        )

    def test_unavailable_engine(self):

        from dataclasses import replace

        self.detector.return_value = replace(
            self.environment,
            available=False,
            error="Suricata unavailable"
        )

        with self.assertRaisesRegex(
            SuricataExecutionError,
            "Suricata unavailable"
        ):

            self.runner.analyze(self.capture)

    def test_missing_configuration(self):

        from dataclasses import replace

        self.detector.return_value = replace(
            self.environment,
            config_available=False
        )

        with self.assertRaisesRegex(
            SuricataExecutionError,
            "configuration unavailable"
        ):

            self.runner.analyze(self.capture)

    def test_missing_default_rules(self):

        from dataclasses import replace

        self.detector.return_value = replace(
            self.environment,
            rules_available=False
        )

        with self.assertRaisesRegex(
            SuricataExecutionError,
            "ruleset unavailable"
        ):

            self.runner.analyze(self.capture)


if __name__ == "__main__":
    unittest.main()
