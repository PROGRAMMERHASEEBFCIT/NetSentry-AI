import subprocess
import json

from collections import Counter
from backend.capture_path import resolve_capture_path

# Section 1: Common TCP services

TCP_SERVICES = {
    20: "FTP Data",
    21: "FTP Control",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP Submission",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "Alternative HTTP",
}


# Section 2: Common UDP services

UDP_SERVICES = {
    53: "DNS",
    67: "DHCP Server",
    68: "DHCP Client",
    69: "TFTP",
    123: "NTP",
    161: "SNMP",
    162: "SNMP Trap",
    443: "HTTPS / QUIC",
    500: "IKE",
    514: "Syslog",
    1900: "SSDP",
    4500: "IPsec NAT-T",
    5353: "mDNS",
    5355: "LLMNR",
}


# Section 3: Identify possible network service


def identify_service(port, protocol):

    if protocol == "TCP":

        return TCP_SERVICES.get(port, "Unknown")

    return UDP_SERVICES.get(port, "Unknown")


# Section 4: Port analysis function


def analyze_ports(capture_path=None):

    capture_path = resolve_capture_path(capture_path)

    # Section 5: Build TShark command

    command = [
        "tshark",
        "-r",
        str(capture_path),
        "-Y",
        "tcp or udp",
        "-T",
        "fields",
        "-E",
        "occurrence=f",
        "-e",
        "tcp.dstport",
        "-e",
        "udp.dstport",
    ]

    # Section 6: Execute TShark

    result = subprocess.run(command, capture_output=True, text=True, timeout=120)

    if result.returncode != 0:

        raise RuntimeError(result.stderr)

    # Section 7: Initialize counters

    tcp_packets = 0

    udp_packets = 0

    tcp_port_counts = Counter()

    udp_port_counts = Counter()

    # Section 8: Process captured ports

    for line in result.stdout.splitlines():

        fields = line.split("\t")

        if len(fields) != 2:

            continue

        tcp_port = fields[0]

        udp_port = fields[1]

        # TCP packet processing

        if tcp_port:

            port = int(tcp_port)

            tcp_packets += 1

            tcp_port_counts[port] += 1

        # UDP packet processing

        if udp_port:

            port = int(udp_port)

            udp_packets += 1

            udp_port_counts[port] += 1

    # Section 9: Generate TCP statistics

    tcp_destination_ports = []

    for port, count in tcp_port_counts.most_common(10):

        tcp_destination_ports.append(
            {"port": port, "service": identify_service(port, "TCP"), "packets": count}
        )

    # Section 10: Generate UDP statistics

    udp_destination_ports = []

    for port, count in udp_port_counts.most_common(10):

        udp_destination_ports.append(
            {"port": port, "service": identify_service(port, "UDP"), "packets": count}
        )

    # Section 11: Return structured report

    return {
        "tcp_packets": tcp_packets,
        "udp_packets": udp_packets,
        "tcp_destination_ports": tcp_destination_ports,
        "udp_destination_ports": udp_destination_ports,
    }


# Section 12: Independent testing

if __name__ == "__main__":

    print("=" * 50)

    print("NetSentry AI - Port Analyzer")

    print("=" * 50)

    try:

        path = input("Enter capture path (Enter for default): ").strip()

        report = analyze_ports(path or None)

        print(json.dumps(report, indent=4))

    except Exception as error:

        print("Port Analysis Error:", error)

        raise SystemExit(1)
