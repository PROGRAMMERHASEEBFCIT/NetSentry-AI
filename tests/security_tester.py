import unittest
import time

from pathlib import Path

from backend.config_manager import DEFAULT_SETTINGS
from backend.report_manager import generate_report

from detection.icmp_detector import detect_icmp
from detection.port_scan_detector import detect_port_scan
from detection.dns_detector import detect_dns

# Section 1: Testing configuration

PROJECT_ROOT = Path(__file__).resolve().parents[1]

TEST_DIRECTORY = PROJECT_ROOT / "network_capture" / "test_captures"

TEST_SETTINGS = DEFAULT_SETTINGS.copy()


# Section 2: Resolve testing capture paths


def get_capture(filename):

    capture_path = TEST_DIRECTORY / filename

    if not capture_path.is_file():

        raise FileNotFoundError(f"Test capture missing: {capture_path}")

    return capture_path


# Section 3: Security regression tests


class SecurityTests(unittest.TestCase):

    # Prepare detector results once

    @classmethod
    def setUpClass(cls):

        cls.normal_report = generate_report(
            get_capture("normal.pcap"), settings=TEST_SETTINGS
        )

        cls.icmp_result = detect_icmp(
            get_capture("high_icmp.pcap"), settings=TEST_SETTINGS
        )

        cls.icmp_boundary = detect_icmp(
            get_capture("icmp_boundary.pcap"), settings=TEST_SETTINGS
        )

        cls.port_result = detect_port_scan(
            get_capture("port_scan.pcap"), settings=TEST_SETTINGS
        )

        cls.dns_frequency = detect_dns(
            get_capture("dns_frequency.pcap"), settings=TEST_SETTINGS
        )

        cls.dns_length = detect_dns(
            get_capture("dns_length.pcap"), settings=TEST_SETTINGS
        )

        cls.dns_labels = detect_dns(
            get_capture("dns_labels.pcap"), settings=TEST_SETTINGS
        )

    # Section 4: Normal traffic tests

    def test_01_normal_packet_count(self):

        packets = self.normal_report["network_analysis"]["packet_analysis"][
            "total_packets"
        ]

        self.assertEqual(packets, 100)

    def test_02_normal_traffic_no_alerts(self):

        alerts = self.normal_report["security_summary"]["total_alerts"]

        self.assertEqual(alerts, 0)

    def test_03_normal_security_status(self):

        status = self.normal_report["security_summary"]["status"]

        self.assertEqual(status, "No thresholds exceeded")

    # Section 5: ICMP detection tests

    def test_04_icmp_packet_count(self):

        self.assertEqual(self.icmp_result["icmp_packets"], 40)

    def test_05_icmp_percentage(self):

        self.assertEqual(self.icmp_result["icmp_percentage"], 40.0)

    def test_06_high_icmp_alert(self):

        self.assertEqual(self.icmp_result["total_alerts"], 1)

    def test_07_icmp_alert_type(self):

        alert = self.icmp_result["alerts"][0]

        self.assertEqual(alert["type"], "High ICMP proportion")

    def test_08_icmp_boundary_percentage(self):

        self.assertEqual(self.icmp_boundary["icmp_percentage"], 25.0)

    def test_09_icmp_boundary_no_alert(self):

        self.assertEqual(self.icmp_boundary["total_alerts"], 0)

    # Section 6: Port scan detection tests

    def test_10_port_connection_attempts(self):

        self.assertEqual(self.port_result["total_connection_attempts"], 15)

    def test_11_port_scan_alert(self):

        self.assertEqual(self.port_result["total_alerts"], 1)

    def test_12_unique_destination_ports(self):

        alert = self.port_result["alerts"][0]

        self.assertEqual(alert["unique_ports"], 15)

    def test_13_port_scan_alert_type(self):

        alert = self.port_result["alerts"][0]

        self.assertEqual(alert["type"], "Potential Port Scan")

    # Section 7: DNS frequency detection tests

    def test_14_dns_query_count(self):

        self.assertEqual(self.dns_frequency["total_queries"], 30)

    def test_15_dns_unique_domains(self):

        self.assertEqual(self.dns_frequency["unique_domains"], 1)

    def test_16_dns_frequency_alert(self):

        self.assertEqual(self.dns_frequency["total_alerts"], 1)

    def test_17_dns_frequency_alert_type(self):

        alert = self.dns_frequency["alerts"][0]

        self.assertEqual(alert["type"], "High DNS Query Frequency")

    # Section 8: DNS length detection tests

    def test_18_dns_length_alert(self):

        self.assertEqual(self.dns_length["total_alerts"], 1)

    def test_19_dns_length_alert_type(self):

        alert = self.dns_length["alerts"][0]

        self.assertEqual(alert["type"], "Unusually Long Domain")

    # Section 9: DNS label detection tests

    def test_20_dns_label_alert(self):

        self.assertEqual(self.dns_labels["total_alerts"], 1)

    def test_21_dns_label_alert_type(self):

        alert = self.dns_labels["alerts"][0]

        self.assertEqual(alert["type"], "High DNS Label Count")

    # Section 10: Configurable threshold tests

    def test_22_adjusted_icmp_threshold(self):

        settings = TEST_SETTINGS.copy()

        settings["icmp_threshold"] = 50

        result = detect_icmp(get_capture("high_icmp.pcap"), settings=settings)

        self.assertEqual(result["total_alerts"], 0)

    def test_23_adjusted_port_threshold(self):

        settings = TEST_SETTINGS.copy()

        settings["port_scan_threshold"] = 20

        result = detect_port_scan(get_capture("port_scan.pcap"), settings=settings)

        self.assertEqual(result["total_alerts"], 0)

    def test_24_adjusted_dns_threshold(self):

        settings = TEST_SETTINGS.copy()

        settings["dns_frequency_threshold"] = 40

        result = detect_dns(get_capture("dns_frequency.pcap"), settings=settings)

        self.assertEqual(result["total_alerts"], 0)


# Section 11: Execute automated tests


def main():

    print("=" * 60)

    print("NetSentry AI - Security Regression Testing")

    print("=" * 60)

    start_time = time.perf_counter()

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SecurityTests)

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

    print("SECURITY TEST SUMMARY")

    print("=" * 60)

    print("Total tests:", result.testsRun)

    print("Passed:", passed)

    print("Failed:", len(result.failures))

    print("Errors:", len(result.errors))

    print("Execution time:", round(elapsed, 4), "seconds")

    if result.wasSuccessful():

        print("ALL SECURITY TESTS PASSED")

    else:

        print("SECURITY TESTS REQUIRE REVIEW")

    return 0 if result.wasSuccessful() else 1


# Section 12: Application entry point

if __name__ == "__main__":

    raise SystemExit(main())
