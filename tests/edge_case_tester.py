import unittest
import time

from pathlib import Path
from unittest.mock import patch

from backend.report_manager import generate_report

from backend.config_manager import DEFAULT_SETTINGS, validate_settings

from backend.capture_manager import capture_packets

from database.history_analyzer import analyze_history

from ai_engine.interactive_assistant import ask_assistant

# Section 1: Testing configuration

PROJECT_ROOT = Path(__file__).resolve().parents[1]

TEST_DIRECTORY = PROJECT_ROOT / "network_capture" / "test_captures"


# Section 2: Edge-case testing class


class EdgeCaseTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.empty_report = generate_report(
            TEST_DIRECTORY / "empty.pcap", settings=DEFAULT_SETTINGS.copy()
        )

        cls.intelligence = {
            "current_network": {},
            "historical_network": {
                "status": "Insufficient historical data",
                "sessions_analyzed": 0,
            },
        }

    # Section 3: Empty capture tests

    def test_01_empty_packet_count(self):

        packets = self.empty_report["network_analysis"]["packet_analysis"][
            "total_packets"
        ]

        self.assertEqual(packets, 0)

    def test_02_empty_capture_status(self):

        status = self.empty_report["security_summary"]["status"]

        self.assertEqual(status, "Insufficient capture data")

    def test_03_empty_capture_alerts(self):

        alerts = self.empty_report["security_summary"]["total_alerts"]

        self.assertEqual(alerts, 0)

    # Section 4: Invalid capture files

    def test_04_corrupted_capture(self):

        with self.assertRaises(RuntimeError):

            generate_report(TEST_DIRECTORY / "corrupted.pcap")

    def test_05_unsupported_extension(self):

        with self.assertRaises(ValueError):

            generate_report(TEST_DIRECTORY / "unsupported.txt")

    def test_06_missing_capture(self):

        with self.assertRaises(FileNotFoundError):

            generate_report(TEST_DIRECTORY / "missing.pcap")

    # Section 5: Configuration validation

    def test_07_valid_default_settings(self):

        result = validate_settings(DEFAULT_SETTINGS.copy())

        self.assertEqual(result, DEFAULT_SETTINGS)

    def test_08_invalid_icmp_threshold(self):

        settings = DEFAULT_SETTINGS.copy()

        settings["icmp_threshold"] = 101

        with self.assertRaises(ValueError):

            validate_settings(settings)

    def test_09_negative_icmp_threshold(self):

        settings = DEFAULT_SETTINGS.copy()

        settings["icmp_threshold"] = -5

        with self.assertRaises(ValueError):

            validate_settings(settings)

    def test_10_invalid_port_threshold(self):

        settings = DEFAULT_SETTINGS.copy()

        settings["port_scan_threshold"] = 0

        with self.assertRaises(ValueError):

            validate_settings(settings)

    def test_11_invalid_dns_frequency(self):

        settings = DEFAULT_SETTINGS.copy()

        settings["dns_frequency_threshold"] = -1

        with self.assertRaises(ValueError):

            validate_settings(settings)

    def test_12_invalid_dns_length(self):

        settings = DEFAULT_SETTINGS.copy()

        settings["dns_length_threshold"] = 300

        with self.assertRaises(ValueError):

            validate_settings(settings)

    def test_13_invalid_dns_label_count(self):

        settings = DEFAULT_SETTINGS.copy()

        settings["dns_label_threshold"] = 0

        with self.assertRaises(ValueError):

            validate_settings(settings)

    def test_14_invalid_setting_type(self):

        settings = DEFAULT_SETTINGS.copy()

        settings["icmp_threshold"] = "twenty"

        with self.assertRaises(ValueError):

            validate_settings(settings)

    def test_15_unknown_setting(self):

        settings = DEFAULT_SETTINGS.copy()

        settings["unknown_setting"] = 100

        with self.assertRaises(ValueError):

            validate_settings(settings)

    # Section 6: Invalid capture requests

    def test_16_zero_capture_duration(self):

        with self.assertRaises(ValueError):

            capture_packets("test_interface", duration=0)

    def test_17_excessive_capture_duration(self):

        with self.assertRaises(ValueError):

            capture_packets("test_interface", duration=301)

    def test_18_empty_interface(self):

        with self.assertRaises(ValueError):

            capture_packets("", duration=10)

    def test_19_invalid_interface_argument(self):

        with self.assertRaises(ValueError):

            capture_packets("-invalid", duration=10)

    # Section 7: AI assistant error handling

    def test_20_empty_question(self):

        with self.assertRaises(ValueError):

            ask_assistant("", self.intelligence)

    def test_21_whitespace_question(self):

        with self.assertRaises(ValueError):

            ask_assistant("     ", self.intelligence)

    def test_22_offline_general_question(self):

        with patch(
            "ai_engine.interactive_assistant.check_ai_server", return_value=False
        ), patch("ai_engine.interactive_assistant.generate_response") as model:

            with self.assertRaises(RuntimeError):

                ask_assistant("What is a firewall?", self.intelligence)

            model.assert_not_called()

    def test_23_offline_historical_question(self):

        with patch(
            "ai_engine.interactive_assistant.check_ai_server", return_value=False
        ) as server:

            result = ask_assistant(
                "How many historical sessions are stored?", self.intelligence
            )

        self.assertEqual(result["response_source"], "Historical Factual Engine")

        self.assertIn("0 stored", result["response"])

        server.assert_not_called()

    # Section 8: Missing historical evidence

    def test_24_empty_database_history(self):

        with patch("database.history_analyzer.get_sessions", return_value=[]):

            history = analyze_history()

        self.assertEqual(history["status"], "Insufficient historical data")

    def test_25_unavailable_protocol_history(self):

        result = ask_assistant("Compare ICMPv6 protocol counts", self.intelligence)

        self.assertIn("unavailable", result["response"].lower())


# Section 9: Execute automated tests


def main():

    print("=" * 60)

    print("NetSentry AI - Edge Case Testing")

    print("=" * 60)

    start_time = time.perf_counter()

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(EdgeCaseTests)

    runner = unittest.TextTestRunner(verbosity=2)

    result = runner.run(suite)

    elapsed = time.perf_counter() - start_time

    passed = (
        result.testsRun
        - len(result.failures)
        - len(result.errors)
        - len(result.skipped)
    )

    print("\n" + "=" * 60)

    print("EDGE CASE TEST SUMMARY")

    print("=" * 60)

    print("Total tests:", result.testsRun)

    print("Passed:", passed)

    print("Failed:", len(result.failures))

    print("Errors:", len(result.errors))

    print("Execution time:", round(elapsed, 4), "seconds")

    if result.wasSuccessful():

        print("ALL EDGE CASE TESTS PASSED")

    else:

        print("EDGE CASE TESTS REQUIRE REVIEW")

    return 0 if result.wasSuccessful() else 1


# Section 10: Application entry point

if __name__ == "__main__":

    raise SystemExit(main())
