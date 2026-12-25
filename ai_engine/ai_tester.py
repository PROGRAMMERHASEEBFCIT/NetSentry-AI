import time

from ai_engine.factual_engine import get_factual_response
from ai_engine.factual_engine import normalize_question
from ai_engine.factual_engine import correct_spelling

from ai_engine.prompt_builder import extract_security_context

from backend.report_manager import generate_report
from tests.ai_fixture_generator import generate_ai_fixture

# Section 1: Initialize test counters

passed_tests = 0

failed_tests = 0


# Section 2: Reusable testing function


def run_test(name, condition):

    global passed_tests
    global failed_tests

    if condition:

        passed_tests += 1

        print(f"[PASS] {name}")

    else:

        failed_tests += 1

        print(f"[FAIL] {name}")


# Section 3: Prepare controlled test intelligence


def prepare_test_intelligence():

    settings = {
        "icmp_threshold": 25,
        "port_scan_threshold": 10,
        "dns_frequency_threshold": 20,
        "dns_length_threshold": 100,
        "dns_label_threshold": 7,
    }

    report = generate_report(
        capture_path=generate_ai_fixture(),settings=settings)

    context = extract_security_context(report)

    intelligence = {
        "current_network": context,
        "historical_network": {"status": "Insufficient historical data"},
    }

    return intelligence


# Section 4: Test factual questions


def test_factual_questions(intelligence):

    questions = [
        ("Total packet count", "How many packets were captured?", "100"),
        ("TCP packet count", "How many TCP packets?", "61"),
        ("UDP packet count", "How many UDP packets?", "10"),
        ("ICMP packet count", "How many ICMP packets?", "28"),
        ("ICMP percentage", "What is the ICMP percentage?", "28.0%"),
        ("DNS query count", "How many DNS queries?", "3"),
        ("Unique domains", "How many unique domains?", "1"),
        ("Security alert count", "How many security alerts?", "1"),
        ("Traffic volume", "How much traffic was captured?", "22,000"),
        ("Port scan alerts", "How many port scan alerts?", "0"),
        ("DNS security alerts", "How many DNS security alerts?", "0"),
        ("Security status", "What is the security status?", "Review recommended"),
        ("Dominant protocol", "What is the most common protocol?", "TCP"),
        ("Detection configuration", "Show detection thresholds", "ICMP threshold: 25%"),
        ("Network summary", "Summarize my network", "Captured packets: 100"),
        ("ICMP alert explanation", "Explain the ICMP alert", "25%"),
        ("Security assessment", "Is my network under attack?", "do not establish"),
        ("Historical ICMP protection", "Has ICMP traffic increased?", "not available"),
        ("Security alert explanation", "Explain security alerts", "Informational"),
    ]

    for name, question, expected in questions:

        response = get_factual_response(question, intelligence)

        condition = response is not None and expected.lower() in response.lower()

        run_test(name, condition)

        if not condition:

            print("       Expected:", expected)

            print("       Received:", response)


# Section 5: Test question normalization


def test_normalization():

    question = normalize_question("HOW MANY PACKETS WERE CAPTURED???")

    run_test("Question normalization", question == "how many packets were captured")


# Section 6: Test spelling correction


def test_spelling():

    question = correct_spelling("show detection thresholds")

    run_test("Preserve plural thresholds", question == "show detection thresholds")

    question = correct_spelling("how many packtes")

    run_test("Correct misspelled packets", question == "how many packets")


# Section 7: Test unsupported questions


def test_unsupported_question(intelligence):

    response = get_factual_response("What is the purpose of a firewall?", intelligence)

    run_test("Unsupported question forwarded to AI", response is None)


# Section 8: Main testing engine


def main():

    print("=" * 55)

    print("NetSentry AI - Automated Intelligence Testing")

    print("=" * 55)

    start_time = time.perf_counter()

    print("\nPreparing controlled test data...\n")

    intelligence = prepare_test_intelligence()

    test_factual_questions(intelligence)

    test_normalization()

    test_spelling()

    test_unsupported_question(intelligence)

    end_time = time.perf_counter()

    total_tests = passed_tests + failed_tests

    success_rate = passed_tests / total_tests * 100 if total_tests else 0

    print("\n" + "=" * 55)

    print("TEST SUMMARY")

    print("=" * 55)

    print("Total tests:", total_tests)

    print("Passed:", passed_tests)

    print("Failed:", failed_tests)

    print(f"Success rate: {success_rate:.2f}%")

    print(f"Execution time: " f"{end_time - start_time:.4f} seconds")

    if failed_tests == 0:

        print("\nALL INTELLIGENCE TESTS PASSED")

    else:

        print("\nSOME TESTS REQUIRE ATTENTION")

    print("=" * 55)

    return 0 if failed_tests == 0 else 1


# Section 9: Application entry point

if __name__ == "__main__":

    raise SystemExit(main())
