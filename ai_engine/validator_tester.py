from ai_engine.response_validator import validate_response
from ai_engine.response_validator import build_safe_fallback
from ai_engine.prompt_builder import extract_security_context
from backend.report_manager import generate_report
from tests.ai_fixture_generator import generate_ai_fixture

# Section 1: Prepare controlled network evidence


def prepare_intelligence():

    report = generate_report(
        capture_path=generate_ai_fixture(),
        settings={
            "icmp_threshold": 25,
            "port_scan_threshold": 10,
            "dns_frequency_threshold": 20,
            "dns_length_threshold": 100,
            "dns_label_threshold": 7,
        }
    )

    return {
        "current_network": extract_security_context(report),
        "historical_network": {"status": "Insufficient historical data"},
    }


# Section 2: Prepare simulated AI responses


def create_result(response, completed=True, reason="stop"):

    return {"response": response, "completed": completed, "completion_reason": reason}


# Section 3: Main validation tests


def main():

    print("=" * 55)
    print("NetSentry AI - Response Validation Testing")
    print("=" * 55)

    intelligence = prepare_intelligence()

    tests = [
        (
            "Accurate packet count",
            create_result("A total of 100 packets were captured."),
            True,
        ),
        (
            "Incorrect packet count",
            create_result("A total of 500 packets were captured."),
            False,
        ),
        ("Accurate TCP count", create_result("61 TCP packets were captured."), True),
        ("Incorrect TCP count", create_result("95 TCP packets were captured."), False),
        (
            "Unsupported safety guarantee",
            create_result("Your network is completely safe."),
            False,
        ),
        (
            "Unsupported attack conclusion",
            create_result("The network has been compromised."),
            False,
        ),
        (
            "Unsupported historical ICMP increase",
            create_result("ICMP packets increased by 100%."),
            False,
        ),
        (
            "Accurate DNS query count",
            create_result("3 DNS queries were captured."),
            True,
        ),
        (
            "Incorrect DNS query count",
            create_result("50 DNS queries were captured."),
            False,
        ),
        (
            "Accurate security alert count",
            create_result("The report contains 1 security alerts."),
            True,
        ),
        (
            "Incorrect security alert count",
            create_result("The report contains 12 security alerts."),
            False,
        ),
        ("Empty response", create_result(""), False),
        (
            "Incomplete response",
            create_result("Analyzing network traffic...", completed=False),
            False,
        ),
        (
            "Truncated response",
            create_result("The network statistics indicate", reason="length"),
            False,
        ),
        (
            "Appropriate security limitation",
            create_result(
                "Threshold violations do not prove " "that an attack occurred."
            ),
            True,
        ),
    ]

    passed = 0
    failed = 0

    for name, result, expected in tests:

        validation = validate_response(result, intelligence)

        if validation["valid"] == expected:

            passed += 1
            print(f"[PASS] {name}")

        else:

            failed += 1
            print(f"[FAIL] {name}")
            print(validation)

    # Section 4: Test fallback response

    fallback = build_safe_fallback(intelligence)

    if "Captured packets: 100" in fallback:

        passed += 1
        print("[PASS] Factual fallback response")

    else:

        failed += 1
        print("[FAIL] Factual fallback response")

    # Section 5: Display testing summary

    print("\n" + "=" * 55)
    print("VALIDATION TEST SUMMARY")
    print("=" * 55)

    print("Total tests:", passed + failed)
    print("Passed:", passed)
    print("Failed:", failed)

    print("\nEXAMPLE FACTUAL FALLBACK:\n")
    print(fallback)

    print("\n" + "=" * 55)

    if failed == 0:

        print("ALL VALIDATION TESTS PASSED")

    else:

        print("SOME VALIDATION TESTS FAILED")

    return 0 if failed == 0 else 1


# Section 6: Application entry point

if __name__ == "__main__":

    raise SystemExit(main())
