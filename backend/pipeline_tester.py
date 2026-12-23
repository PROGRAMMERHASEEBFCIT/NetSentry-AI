import time

from backend.report_manager import generate_report
from backend.capture_path import resolve_capture_path

# Section 1: Test result display


def check_result(name, condition):

    if condition:

        print(f"[PASS] {name}")

        return 1

    else:

        print(f"[FAIL] {name}")

        return 0


# Section 2: Pipeline testing function


def test_pipeline(capture_path=None):

    capture_path = resolve_capture_path(capture_path)

    print("\n" + "=" * 60)

    print("NetSentry AI - Integration Testing")

    print("=" * 60)

    print("Capture:", capture_path.name)

    start_time = time.perf_counter()

    # Section 3: Generate complete report

    report = generate_report(capture_path)

    network = report["network_analysis"]

    security = report["security_analysis"]

    summary = report["security_summary"]

    packets = network["packet_analysis"]

    dns = network["dns_analysis"]

    ports = network["port_analysis"]

    icmp = security["icmp_analysis"]

    port_scan = security["port_scan_analysis"]

    dns_security = security["dns_security_analysis"]

    # Section 4: Prepare integration tests

    tests = [
        ("Correct capture filename", report["capture_file"] == capture_path.name),
        ("Non-negative packet count", packets["total_packets"] >= 0),
        ("Non-negative traffic volume", packets["total_bytes"] >= 0),
        (
            "IP version consistency",
            sum(packets["ip_analysis"].values()) == packets["total_packets"],
        ),
        (
            "Protocol distribution consistency",
            sum(packets["protocol_distribution"].values()) == packets["total_packets"],
        ),
        (
            "Traffic direction consistency",
            (
                packets["traffic_direction"]["incoming_packets"]
                + packets["traffic_direction"]["outgoing_packets"]
                + packets["traffic_direction"]["other_packets"]
            )
            == packets["total_packets"],
        ),
        (
            "ICMP packet count consistency",
            icmp["total_packets"] == packets["total_packets"],
        ),
        (
            "Valid ICMP packet count",
            0 <= icmp["icmp_packets"] <= packets["total_packets"],
        ),
        ("Valid ICMP percentage", 0 <= icmp["icmp_percentage"] <= 100),
        (
            "DNS query count consistency",
            dns["total_queries"] == dns_security["total_queries"],
        ),
        (
            "DNS unique domain consistency",
            dns["unique_domains"] == dns_security["unique_domains"],
        ),
        (
            "DNS domain frequency consistency",
            sum(dns["domain_counts"].values()) == dns["total_queries"],
        ),
        (
            "DNS domain count consistency",
            len(dns["domain_counts"]) == dns["unique_domains"],
        ),
        (
            "Valid TCP packet count",
            0 <= ports["tcp_packets"] <= packets["total_packets"],
        ),
        (
            "Valid UDP packet count",
            0 <= ports["udp_packets"] <= packets["total_packets"],
        ),
        ("ICMP alert consistency", icmp["total_alerts"] == len(icmp["alerts"])),
        (
            "Port scan alert consistency",
            port_scan["total_alerts"] == len(port_scan["alerts"]),
        ),
        (
            "DNS alert consistency",
            dns_security["total_alerts"] == len(dns_security["alerts"]),
        ),
        (
            "Combined security alert consistency",
            (
                icmp["total_alerts"]
                + port_scan["total_alerts"]
                + dns_security["total_alerts"]
            )
            == summary["total_alerts"],
        ),
        (
            "Final alert list consistency",
            len(summary["alerts"]) == summary["total_alerts"],
        ),
    ]

    # Section 5: Execute all tests

    passed = 0

    print()

    for name, condition in tests:

        passed += check_result(name, condition)

    # Section 6: Calculate final results

    total_tests = len(tests)

    failed = total_tests - passed

    success_rate = (passed / total_tests) * 100

    elapsed = time.perf_counter() - start_time

    # Section 7: Display test summary

    print("\n" + "=" * 60)

    print("INTEGRATION TEST SUMMARY")

    print("=" * 60)

    print("Total tests:", total_tests)

    print("Passed:", passed)

    print("Failed:", failed)

    print(f"Success rate: {success_rate:.2f}%")

    print(f"Execution time: {elapsed:.2f} seconds")

    print("=" * 60)

    return failed == 0


# Section 8: Independent execution

if __name__ == "__main__":

    path = input("Enter capture path (Enter for default): ").strip()

    try:

        success = test_pipeline(path or None)

        raise SystemExit(0 if success else 1)

    except Exception as error:

        print("Integration Testing Error:", error)

        raise SystemExit(1)
