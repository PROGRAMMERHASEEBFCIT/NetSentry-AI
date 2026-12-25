"""Generate deterministic synthetic evidence for AI regression tests."""

from scapy.all import Ether, ARP, UDP, Raw

from tests.packet_generator import (
    create_base_packet,
    create_tcp_packet,
    create_icmp_packet,
    create_dns_packet,
    save_capture,
    SOURCE_IP,
    DESTINATION_IP,
    SOURCE_MAC,
    DESTINATION_MAC,
)


def generate_ai_fixture():

    packets = []

    # Section 1: TCP traffic

    for _ in range(61):

        packets.append(
            create_tcp_packet(destination_port=55000)
        )

    # Section 2: Ordinary UDP traffic

    for _ in range(7):

        packets.append(
            create_base_packet()
            / UDP(sport=54000, dport=55001)
        )

    # Section 3: DNS queries

    for _ in range(3):

        packets.append(
            create_dns_packet("example.test")
        )

    # Section 4: ICMP traffic

    for _ in range(28):

        packets.append(create_icmp_packet())

    # Section 5: ARP traffic

    packets.append(
        Ether(
            src=SOURCE_MAC,
            dst=DESTINATION_MAC
        )
        / ARP(
            op=1,
            hwsrc=SOURCE_MAC,
            psrc=SOURCE_IP,
            pdst=DESTINATION_IP
        )
    )

    # Section 6: Calculate required payload size

    target_bytes = 22000

    current_bytes = sum(
        len(bytes(packet))
        for packet in packets
    )

    remaining_bytes = target_bytes - current_bytes

    if remaining_bytes < 0:

        raise RuntimeError(
            "Base packets exceed target traffic volume."
        )

    # Section 7: Distribute payload across TCP packets

    payload_size, remainder = divmod(
        remaining_bytes, 61
    )

    for index in range(61):

        size = payload_size

        if index < remainder:

            size += 1

        packets[index] = (
            packets[index]
            / Raw(load=b"\x00" * size)
        )

    # Section 8: Assign deterministic timestamps

    for index, packet in enumerate(packets):

        packet.time = 1767225600 + index * 0.01

    # Section 9: Validate generated evidence

    total_packets = len(packets)

    total_bytes = sum(
        len(bytes(packet))
        for packet in packets
    )

    if total_packets != 100:

        raise RuntimeError("Incorrect packet count.")

    if total_bytes != target_bytes:

        raise RuntimeError("Incorrect traffic volume.")

    # Section 10: Save the synthetic capture

    path = save_capture(
        "ai_regression.pcap",
        packets
    )

    print("Total packets:", total_packets)
    print("Total traffic:", total_bytes, "bytes")
    print("No packets were transmitted.")

    return path


if __name__ == "__main__":

    generate_ai_fixture()
