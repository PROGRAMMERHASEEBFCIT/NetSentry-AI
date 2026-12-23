import subprocess
import json

from backend.capture_path import resolve_capture_path

from backend.config_manager import load_settings

# Section 1: Port scan detection engine


def detect_port_scan(capture_path=None, settings=None):

    capture_path = resolve_capture_path(capture_path)

    # Section 2: Load configurable threshold

    if settings is None:

        settings = load_settings()

    port_scan_threshold = settings["port_scan_threshold"]

    # Section 3: Extract initial TCP connection attempts

    command = [
        "tshark",
        "-r",
        str(capture_path),
        "-Y",
        "tcp.flags.syn == 1 and tcp.flags.ack == 0",
        "-T",
        "fields",
        "-E",
        "occurrence=f",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "ipv6.src",
        "-e",
        "ipv6.dst",
        "-e",
        "tcp.dstport",
    ]

    result = subprocess.run(command, capture_output=True, text=True, timeout=120)

    if result.returncode != 0:

        raise RuntimeError(f"Port scan analysis failed:\n{result.stderr}")

    # Section 4: Initialize connection statistics

    connection_pairs = {}

    total_connection_attempts = 0

    alerts = []

    connections = []

    # Section 5: Analyze TCP connection attempts

    for line in result.stdout.splitlines():

        fields = line.split("\t")

        if len(fields) != 5:

            continue

        ipv4_source = fields[0]

        ipv4_destination = fields[1]

        ipv6_source = fields[2]

        ipv6_destination = fields[3]

        destination_port = fields[4]

        source_ip = ipv4_source or ipv6_source

        destination_ip = ipv4_destination or ipv6_destination

        if not source_ip or not destination_ip:

            continue

        if not destination_port.isdigit():

            continue

        destination_port = int(destination_port)

        if not 0 <= destination_port <= 65535:

            continue

        total_connection_attempts += 1

        # Group connections by source and destination

        connection_key = (source_ip, destination_ip)

        if connection_key not in connection_pairs:

            connection_pairs[connection_key] = set()

        # Sets automatically remove duplicate ports

        connection_pairs[connection_key].add(destination_port)

    # Section 6: Evaluate connection pairs

    for connection_key, ports in connection_pairs.items():

        source_ip, destination_ip = connection_key

        unique_ports = len(ports)

        sorted_ports = sorted(ports)

        connections.append(
            {
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "unique_ports": unique_ports,
                "destination_ports": sorted_ports,
            }
        )

        # Evaluate configurable detection threshold

        if unique_ports >= port_scan_threshold:

            alerts.append(
                {
                    "type": "Potential Port Scan",
                    "severity": "Low",
                    "description": (
                        f"{source_ip} attempted connections "
                        f"to {unique_ports} unique ports "
                        f"on {destination_ip}, meeting or "
                        f"exceeding the configured threshold "
                        f"of {port_scan_threshold} ports."
                    ),
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "unique_ports": unique_ports,
                    "destination_ports": sorted_ports,
                    "threshold": port_scan_threshold,
                }
            )

    # Section 7: Sort connection statistics

    connections.sort(key=lambda connection: connection["unique_ports"], reverse=True)

    # Section 8: Determine detection status

    if alerts:

        status = "Review recommended"

    elif total_connection_attempts == 0:

        status = "No initial TCP connection attempts observed"

    else:

        status = "No thresholds exceeded"

    # Section 9: Return structured detection report

    return {
        "detector": "Port Scan Detector",
        "total_connection_attempts": total_connection_attempts,
        "unique_connection_pairs": len(connection_pairs),
        "threshold": port_scan_threshold,
        "connections": connections,
        "status": status,
        "total_alerts": len(alerts),
        "alerts": alerts,
    }


# Section 10: Independent detector testing

if __name__ == "__main__":

    print("=" * 50)

    print("NetSentry AI - Port Scan Detection Engine")

    print("=" * 50)

    selected_path = input(
        "\nEnter capture file path " "(press Enter for sample capture): "
    ).strip()

    report = detect_port_scan(selected_path or None)

    print(json.dumps(report, indent=4))
