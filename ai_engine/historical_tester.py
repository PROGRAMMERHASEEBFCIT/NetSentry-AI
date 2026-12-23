import unittest
import time

from unittest.mock import patch

from database.history_analyzer import percentage_change
from database.history_analyzer import identify_unique_captures
from database.history_analyzer import calculate_statistics
from database.history_analyzer import verify_protocol_statistics
from database.history_analyzer import analyze_history

from ai_engine.historical_factual_engine import get_historical_response

from ai_engine.interactive_assistant import ask_assistant

# Section 1: Prepare controlled historical records


def prepare_sessions():

    return [
        {
            "session_id": 3,
            "capture_file": "capture_b.pcapng",
            "total_packets": 200,
            "total_bytes": 20000,
            "total_alerts": 0,
        },
        {
            "session_id": 2,
            "capture_file": "capture_a.pcapng",
            "total_packets": 100,
            "total_bytes": 10000,
            "total_alerts": 1,
        },
        {
            "session_id": 1,
            "capture_file": "capture_a.pcapng",
            "total_packets": 100,
            "total_bytes": 10000,
            "total_alerts": 1,
        },
    ]


# Section 2: Prepare controlled protocol statistics


def prepare_protocols(session_id):

    protocols = {
        3: {"TCP": 100, "ICMP": 80, "ICMPv6": 20},
        2: {"TCP": 20, "ICMP": 40, "ICMPv6": 40},
        1: {"TCP": 20, "ICMP": 40, "ICMPv6": 40},
    }

    return protocols.get(session_id, {})


# Section 3: Prepare historical intelligence


def prepare_intelligence():

    with patch(
        "database.history_analyzer.get_sessions", return_value=prepare_sessions()
    ), patch("database.history_analyzer.get_protocols", side_effect=prepare_protocols):

        history = analyze_history()

    return {"current_network": {}, "historical_network": history}


# Section 4: Historical regression tests


class HistoricalTests(unittest.TestCase):

    def setUp(self):

        self.intelligence = prepare_intelligence()

        self.history = self.intelligence["historical_network"]

    # Percentage calculation tests

    def test_01_percentage_increase(self):

        self.assertEqual(percentage_change(100, 200), 100.0)

    def test_02_percentage_decrease(self):

        self.assertEqual(percentage_change(200, 100), -50.0)

    def test_03_unchanged_value(self):

        self.assertEqual(percentage_change(100, 100), 0.0)

    def test_04_zero_baseline(self):

        self.assertIsNone(percentage_change(0, 100))

    def test_05_both_values_zero(self):

        self.assertEqual(percentage_change(0, 0), 0.0)

    # Duplicate identification tests

    def test_06_unique_captures(self):

        unique, repeated = identify_unique_captures(prepare_sessions())

        self.assertEqual(len(unique), 2)

    def test_07_repeated_records(self):

        unique, repeated = identify_unique_captures(prepare_sessions())

        self.assertEqual(repeated, [1])

    # Statistical calculation tests

    def test_08_average_packets(self):

        statistics = calculate_statistics(prepare_sessions())

        self.assertEqual(statistics["average_packets"], 133.33)

    def test_09_unique_average(self):

        statistics = self.history["unique_capture_statistics"]

        self.assertEqual(statistics["average_packets"], 150.0)

    # Protocol integrity tests

    def test_10_valid_protocol_statistics(self):

        result = verify_protocol_statistics(prepare_sessions()[0], prepare_protocols(3))

        self.assertTrue(result["valid"])

    def test_11_invalid_protocol_statistics(self):

        result = verify_protocol_statistics(prepare_sessions()[0], {"TCP": 10})

        self.assertFalse(result["valid"])

    def test_12_missing_protocol_statistics(self):

        result = verify_protocol_statistics(prepare_sessions()[0], {})

        self.assertFalse(result["valid"])

    # Historical comparison tests

    def test_13_packet_comparison(self):

        comparison = self.history["session_comparison"]

        self.assertEqual(comparison["packet_change_percentage"], 100.0)

    def test_14_icmp_comparison(self):

        changes = self.history["protocol_changes"]

        self.assertEqual(changes["ICMP"]["percentage_change"], 100.0)

    def test_15_icmpv6_comparison(self):

        changes = self.history["protocol_changes"]

        self.assertEqual(changes["ICMPv6"]["percentage_change"], -50.0)

    # Historical factual response tests

    def test_16_session_count_response(self):

        answer = get_historical_response(
            "How many historical sessions are stored?", self.intelligence
        )

        self.assertIn("3 stored", answer)

    def test_17_unique_capture_response(self):

        answer = get_historical_response(
            "How many unique captures are there?", self.intelligence
        )

        self.assertIn("2 unique", answer)

    def test_18_icmpv6_response(self):

        answer = get_historical_response(
            "Compare ICMPv6 protocol counts", self.intelligence
        )

        self.assertIn("Decreased by 50.00%", answer)

    def test_19_traffic_rate_limitation(self):

        answer = get_historical_response(
            "Has the packet rate increased?", self.intelligence
        )

        self.assertIn("capture durations", answer)

    def test_20_unsupported_question(self):

        answer = get_historical_response("What is a firewall?", self.intelligence)

        self.assertIsNone(answer)

    # Assistant integration tests

    def test_21_offline_historical_response(self):

        with patch(
            "ai_engine.interactive_assistant.check_ai_server", return_value=False
        ) as server_check, patch(
            "ai_engine.interactive_assistant.generate_response"
        ) as model:

            result = ask_assistant("Compare ICMPv6 protocol counts", self.intelligence)

        self.assertEqual(result["response_source"], "Historical Factual Engine")

        self.assertTrue(result["completed"])

        server_check.assert_not_called()

        model.assert_not_called()

    # Insufficient historical data tests

    def test_22_empty_history(self):

        with patch("database.history_analyzer.get_sessions", return_value=[]):

            history = analyze_history()

        self.assertEqual(history["status"], "Insufficient historical data")

    def test_23_single_session(self):

        with patch(
            "database.history_analyzer.get_sessions",
            return_value=prepare_sessions()[:1],
        ):

            history = analyze_history()

        self.assertEqual(history["status"], "Insufficient historical data")

    def test_24_incomplete_protocol_comparison(self):

        with patch(
            "database.history_analyzer.get_sessions", return_value=prepare_sessions()
        ), patch("database.history_analyzer.get_protocols", return_value={"TCP": 1}):

            history = analyze_history()

        self.assertEqual(history["protocol_changes"], {})


# Section 5: Execute automated tests


def main():

    print("=" * 60)

    print("NetSentry AI - Historical Regression Testing")

    print("=" * 60)

    start_time = time.perf_counter()

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(HistoricalTests)

    runner = unittest.TextTestRunner(verbosity=2)

    result = runner.run(suite)

    elapsed = time.perf_counter() - start_time

    failed = len(result.failures)

    errors = len(result.errors)

    passed = result.testsRun - failed - errors - len(result.skipped)

    print("\n" + "=" * 60)

    print("HISTORICAL TEST SUMMARY")

    print("=" * 60)

    print("Total tests:", result.testsRun)

    print("Passed:", passed)

    print("Failed:", failed)

    print("Errors:", errors)

    print("Execution time:", round(elapsed, 4), "seconds")

    if result.wasSuccessful():

        print("ALL HISTORICAL TESTS PASSED")

    else:

        print("HISTORICAL TESTS REQUIRE REVIEW")

    return 0 if result.wasSuccessful() else 1


# Section 6: Application entry point

if __name__ == "__main__":

    raise SystemExit(main())
