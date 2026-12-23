from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, wrpcap

# Section 1: Testing configuration

PROJECT_ROOT = Path(__file__).resolve().parents[1]

TEST_DIRECTORY = PROJECT_ROOT / "network_capture" / "test_captures"

SOURCE_IP = "192.0.2.10"
DESTINATION_IP = "192.0.2.20"

SOURCE_MAC = "02:00:00:00:00:01"
DESTINATION_MAC = "02:00:00:00:00:02"


# Section 2: Construct Ethernet and IP layers


def create_base_packet():

    return Ether(src=SOURCE_MAC, dst=DESTINATION_MAC) / IP(
        src=SOURCE_IP, dst=DESTINATION_IP
    )


# Section 3: Construct TCP packets


def create_tcp_packet(destination_port=443, flags="A"):

    return create_base_packet() / TCP(sport=50000, dport=destination_port, flags=flags)


# Section 4: Construct ICMP packets


def create_icmp_packet():

    return create_base_packet() / ICMP(type=8)


# Section 5: Construct DNS query packets


def create_dns_packet(domain):

    return (
        create_base_packet()
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=domain, qtype="A"))
    )


# Section 6: Save packets to capture file


def save_capture(filename, packets):

    TEST_DIRECTORY.mkdir(parents=True, exist_ok=True)

    capture_path = TEST_DIRECTORY / filename

    wrpcap(str(capture_path), packets)

    print(f"Created: {filename:<25}" f"Packets: {len(packets):>4}")

    return capture_path


# Section 7: Normal TCP traffic


def generate_normal_capture():

    packets = []

    for i in range(100):

        packets.append(create_tcp_packet())

    return save_capture("normal.pcap", packets)


# Section 8: High ICMP proportion


def generate_high_icmp_capture():

    packets = []

    for i in range(40):

        packets.append(create_icmp_packet())

    for i in range(60):

        packets.append(create_tcp_packet())

    return save_capture("high_icmp.pcap", packets)


# Section 9: Synthetic port scan evidence


def generate_port_scan_capture():

    packets = []

    for port in range(8000, 8015):

        packets.append(create_tcp_packet(destination_port=port, flags="S"))

    return save_capture("port_scan.pcap", packets)


# Section 10: Repeated DNS queries


def generate_dns_frequency_capture():

    packets = []

    for i in range(30):

        packets.append(create_dns_packet("example.test"))

    return save_capture("dns_frequency.pcap", packets)


# Section 11: Unusually long domain


def generate_dns_length_capture():

    domain = "a" * 55 + "." + "b" * 55 + ".test"

    packets = [create_dns_packet(domain)]

    return save_capture("dns_length.pcap", packets)


# Section 12: Excessive DNS labels


def generate_dns_labels_capture():

    domain = "a.b.c.d.e.f.g.h.test"

    packets = [create_dns_packet(domain)]

    return save_capture("dns_labels.pcap", packets)


# Section 13: ICMP threshold boundary


def generate_icmp_boundary_capture():

    packets = []

    for i in range(25):

        packets.append(create_icmp_packet())

    for i in range(75):

        packets.append(create_tcp_packet())

    return save_capture("icmp_boundary.pcap", packets)


# Section 14: Generate all testing captures


def main():

    print("=" * 65)

    print("NetSentry AI - Synthetic Packet Generator")

    print("=" * 65)

    generate_normal_capture()

    generate_high_icmp_capture()

    generate_port_scan_capture()

    generate_dns_frequency_capture()

    generate_dns_length_capture()

    generate_dns_labels_capture()

    generate_icmp_boundary_capture()

    print("=" * 65)

    print("All test captures generated successfully.")

    print("Directory:", TEST_DIRECTORY)

    print("No packets were transmitted.")


# Section 15: Application entry point

if __name__ == "__main__":

    main()
