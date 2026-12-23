from version import APP_VERSION

import json
import os
import tempfile

from pathlib import Path
from datetime import datetime

from backend.capture_path import resolve_capture_path

from backend.config_manager import load_settings, validate_settings

from backend.packet_analyzer import analyze_packets

from backend.dns_analyzer import analyze_dns

from backend.port_analyzer import analyze_ports

from detection.icmp_detector import detect_icmp

from detection.port_scan_detector import detect_port_scan

from detection.dns_detector import detect_dns

# Section 1: Project configuration

project_root = Path(__file__).resolve().parent.parent

reports_directory = project_root / "reports"

report_path = reports_directory / "security_report.json"


# Section 2: Generate comprehensive security report


def generate_report(
    capture_path=None,
    settings=None,
    local_addresses=None
):

    capture_path = resolve_capture_path(capture_path)

    # Section 3: Load a consistent configuration snapshot

    if settings is None:

        settings = load_settings()

    settings = validate_settings(settings)

    # Section 4: Network analysis engines

    packet_report = analyze_packets(
        capture_path,
        local_addresses=local_addresses
    )

    dns_report = analyze_dns(capture_path)

    port_report = analyze_ports(capture_path)

    # Section 5: Security detection engines

    icmp_report = detect_icmp(capture_path, settings=settings)

    port_scan_report = detect_port_scan(capture_path, settings=settings)

    dns_security_report = detect_dns(capture_path, settings=settings)

    # Section 6: Combine security alerts

    all_alerts = []

    all_alerts.extend(icmp_report["alerts"])

    all_alerts.extend(port_scan_report["alerts"])

    all_alerts.extend(dns_security_report["alerts"])

    # Section 7: Determine overall security status

    if packet_report["total_packets"] == 0:

        security_status = "Insufficient capture data"

    elif all_alerts:

        security_status = "Review recommended"

    else:

        security_status = "No thresholds exceeded"

    # Section 8: Construct comprehensive report

    report = {
        "application": "NetSentry AI",
        "version": APP_VERSION,
        "report_type": "Automated Network Security Report",
        "timestamp": datetime.now().astimezone().isoformat(),
        "capture_file": capture_path.name,
        # Record the exact detection thresholds used
        "detection_configuration": {
            "icmp_threshold": settings["icmp_threshold"],
            "port_scan_threshold": settings["port_scan_threshold"],
            "dns_frequency_threshold": settings["dns_frequency_threshold"],
            "dns_length_threshold": settings["dns_length_threshold"],
            "dns_label_threshold": settings["dns_label_threshold"],
        },
        # Network analysis results
        "network_analysis": {
            "packet_analysis": packet_report,
            "dns_analysis": dns_report,
            "port_analysis": port_report,
        },
        # Security detection results
        "security_analysis": {
            "icmp_analysis": icmp_report,
            "port_scan_analysis": port_scan_report,
            "dns_security_analysis": dns_security_report,
        },
        # Combined security summary
        "security_summary": {
            "status": security_status,
            "total_alerts": len(all_alerts),
            "alerts": all_alerts,
        },
    }

    return report


# Section 9: Save security report safely


def save_report(report):

    reports_directory.mkdir(parents=True, exist_ok=True)

    temporary_path = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=reports_directory,
            suffix=".tmp",
            delete=False,
        ) as file:

            temporary_path = Path(file.name)

            json.dump(report, file, indent=4)

        os.replace(temporary_path, report_path)

    finally:

        if temporary_path is not None:

            temporary_path.unlink(missing_ok=True)

    return report_path


# Section 10: Display report summary


def display_summary(report):

    network = report["network_analysis"]

    packets = network["packet_analysis"]

    dns = network["dns_analysis"]

    ports = network["port_analysis"]

    security = report["security_summary"]

    configuration = report["detection_configuration"]

    print("\n" + "=" * 50)

    print("NETWORK SECURITY REPORT")

    print("=" * 50)

    print(f"Capture file: {report['capture_file']}")

    print(f"Timestamp: {report['timestamp']}")

    print(f"Total packets: {packets['total_packets']}")

    print(f"Total bytes: {packets['total_bytes']}")

    print(f"TCP packets: {ports['tcp_packets']}")

    print(f"UDP packets: {ports['udp_packets']}")

    print(f"DNS queries: {dns['total_queries']}")

    print(f"Unique domains: {dns['unique_domains']}")

    print(f"Security status: {security['status']}")

    print(f"Total alerts: {security['total_alerts']}")

    # Display effective detection thresholds

    print("\nDetection configuration:")

    for key, value in configuration.items():

        print(f"{key}: {value}")

    # Display security alerts

    if security["alerts"]:

        print("\nSecurity alerts:")

        for alert in security["alerts"]:

            print(f"\n[{alert['severity']}] " f"{alert['type']}")

            print(alert["description"])

    else:

        print("\nNo alerts generated.")


# Section 11: Independent report generation

if __name__ == "__main__":

    print("=" * 50)

    print("NetSentry AI - Report Generation Engine")

    print("=" * 50)

    selected_path = input(
        "\nEnter capture file path " "(press Enter for sample capture): "
    ).strip()

    report = generate_report(selected_path or None)

    saved_path = save_report(report)

    display_summary(report)

    print(f"\nReport saved to: {saved_path}")
