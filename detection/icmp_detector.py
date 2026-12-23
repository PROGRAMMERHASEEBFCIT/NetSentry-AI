import subprocess
import json

from backend.capture_path import resolve_capture_path

from backend.config_manager import load_settings

# Section 1: ICMP detection engine


def detect_icmp(capture_path=None, settings=None):

    capture_path = resolve_capture_path(capture_path)

    # Section 2: Load configurable threshold

    if settings is None:

        settings = load_settings()

    icmp_threshold = settings["icmp_threshold"]

    # Section 3: Extract packet protocols

    command = [
        "tshark",
        "-r",
        str(capture_path),
        "-T",
        "fields",
        "-e",
        "frame.protocols",
    ]

    result = subprocess.run(command, capture_output=True, text=True, timeout=120)

    if result.returncode != 0:

        raise RuntimeError(f"ICMP analysis failed:\n{result.stderr}")

    # Section 4: Initialize statistics

    total_packets = 0

    icmp_packets = 0

    alerts = []

    # Section 5: Analyze captured packets

    for line in result.stdout.splitlines():

        total_packets += 1

        protocols = line.strip().split(":")

        if "icmp" in protocols or "icmpv6" in protocols:

            icmp_packets += 1

    # Section 6: Calculate ICMP percentage

    if total_packets > 0:

        icmp_percentage = round((icmp_packets / total_packets) * 100, 2)

    else:

        icmp_percentage = 0.0

    # Section 7: Evaluate security threshold

    if total_packets == 0:

        status = "Insufficient capture data"

    elif icmp_percentage > icmp_threshold:

        status = "Review recommended"

        alerts.append(
            {
                "type": "High ICMP proportion",
                "severity": "Informational",
                "description": (
                    f"ICMP traffic represents "
                    f"{icmp_percentage}% of captured packets, "
                    f"exceeding the configured threshold "
                    f"of {icmp_threshold}%."
                ),
                "observed_percentage": icmp_percentage,
                "threshold_percentage": icmp_threshold,
            }
        )

    else:

        status = "No thresholds exceeded"

    # Section 8: Return structured security report

    return {
        "detector": "ICMP Traffic Detector",
        "total_packets": total_packets,
        "icmp_packets": icmp_packets,
        "icmp_percentage": icmp_percentage,
        "threshold_percentage": icmp_threshold,
        "status": status,
        "total_alerts": len(alerts),
        "alerts": alerts,
    }


# Section 9: Independent detector testing

if __name__ == "__main__":

    print("=" * 50)

    print("NetSentry AI - ICMP Detection Engine")

    print("=" * 50)

    selected_path = input(
        "\nEnter capture file path " "(press Enter for sample capture): "
    ).strip()

    report = detect_icmp(selected_path or None)

    print(json.dumps(report, indent=4))
