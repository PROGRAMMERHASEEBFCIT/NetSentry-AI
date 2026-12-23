import subprocess
import json

from collections import Counter
from backend.capture_path import resolve_capture_path

# Section 1: Local network configuration

import ipaddress


# Section 2: Packet analysis function


def analyze_packets(capture_path=None, local_addresses=None):

    local_ips = {
        ipaddress.ip_address(address)
        for address in (local_addresses or [])
    }

    def is_local(address):

        if not address:
            return False

        try:
            return ipaddress.ip_address(address) in local_ips

        except ValueError:
            return False

    capture_path = resolve_capture_path(capture_path)

    # Section 3: Build TShark command

    command = [
        "tshark",
        "-r",
        str(capture_path),
        "-T",
        "fields",
        "-E",
        "occurrence=f",
        "-e",
        "frame.number",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "ipv6.src",
        "-e",
        "ipv6.dst",
        "-e",
        "_ws.col.Protocol",
        "-e",
        "frame.len",
    ]

    # Section 4: Execute TShark

    result = subprocess.run(command, capture_output=True, text=True, timeout=120)

    if result.returncode != 0:

        raise RuntimeError(result.stderr)

    # Section 5: Initialize counters

    total_packets = 0
    total_bytes = 0

    ipv4_packets = 0
    ipv6_packets = 0
    non_ip_packets = 0

    incoming_packets = 0
    outgoing_packets = 0
    other_packets = 0

    incoming_bytes = 0
    outgoing_bytes = 0

    protocol_counts = Counter()

    destination_counts = Counter()

    destination_bytes = Counter()

    # Section 6: Process captured packets

    for line in result.stdout.splitlines():

        fields = line.split("\t")

        if len(fields) != 7:

            continue

        frame_number = fields[0]

        ipv4_source = fields[1]

        ipv4_destination = fields[2]

        ipv6_source = fields[3]

        ipv6_destination = fields[4]

        protocol = fields[5] or "Unknown"

        frame_length = int(fields[6])

        # Section 7: Count packets and bytes

        total_packets += 1

        total_bytes += frame_length

        protocol_counts[protocol] += 1

        # Section 8: Identify IP version

        if ipv4_source or ipv4_destination:

            ipv4_packets += 1

            destination = ipv4_destination

        elif ipv6_source or ipv6_destination:

            ipv6_packets += 1

            destination = ipv6_destination

        else:

            non_ip_packets += 1

            destination = None

        # Section 9: Destination statistics

        if destination:

            destination_counts[destination] += 1

            destination_bytes[destination] += frame_length

        # Section 10: Traffic direction

        if is_local(ipv4_source) or is_local(ipv6_source):

            outgoing_packets += 1

            outgoing_bytes += frame_length

        elif is_local(ipv4_destination) or is_local(ipv6_destination):

            incoming_packets += 1

            incoming_bytes += frame_length

        else:

            other_packets += 1

    # Section 11: Identify top destinations

    top_destinations = []

    for ip_address, packet_count in destination_counts.most_common(10):

        top_destinations.append(
            {
                "ip_address": ip_address,
                "packets": packet_count,
                "bytes": destination_bytes[ip_address],
            }
        )

    # Section 12: Generate structured analysis

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "ip_analysis": {
            "ipv4_packets": ipv4_packets,
            "ipv6_packets": ipv6_packets,
            "non_ip_packets": non_ip_packets,
        },
        "protocol_distribution": dict(protocol_counts),
        "top_destinations": top_destinations,
        "traffic_direction": {
            "incoming_packets": incoming_packets,
            "outgoing_packets": outgoing_packets,
            "other_packets": other_packets,
            "incoming_bytes": incoming_bytes,
            "outgoing_bytes": outgoing_bytes,
        },
    }


# Section 13: Independent testing

if __name__ == "__main__":

    print("=" * 50)

    print("NetSentry AI - Packet Analyzer")

    print("=" * 50)

    try:

        path = input("Enter capture path (Enter for default): ").strip()

        report = analyze_packets(path or None)

        print(json.dumps(report, indent=4))

    except Exception as error:

        print("Packet Analysis Error:", error)

        raise SystemExit(1)
