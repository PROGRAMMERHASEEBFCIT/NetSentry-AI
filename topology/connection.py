"""Immutable directed network communication observations."""

from dataclasses import dataclass
from ipaddress import ip_address

from topology.endpoint import (
    normalize_endpoint,
    validate_counter
)


@dataclass(frozen=True, slots=True)
class NetworkConnection:

    source: str
    destination: str

    packet_count: int
    byte_count: int

    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0
    other_packets: int = 0

    def __post_init__(self):

        source = normalize_endpoint(self.source)

        destination = normalize_endpoint(
            self.destination
        )

        object.__setattr__(
            self,
            "source",
            source
        )

        object.__setattr__(
            self,
            "destination",
            destination
        )

        if (
            ip_address(source).version
            != ip_address(destination).version
        ):

            raise ValueError(
                "Endpoint IP versions must match."
            )

        for name in (
            "packet_count",
            "byte_count",
            "tcp_packets",
            "udp_packets",
            "icmp_packets",
            "other_packets"
        ):

            validate_counter(
                name,
                getattr(self, name)
            )

        if self.packet_count == 0:

            raise ValueError(
                "Connection requires observed packets."
            )

        protocol_total = (
            self.tcp_packets
            + self.udp_packets
            + self.icmp_packets
            + self.other_packets
        )

        if protocol_total != self.packet_count:

            raise ValueError(
                "Protocol counts do not match packet count."
            )

    @property
    def key(self):

        return (
            self.source,
            self.destination
        )

    @property
    def ip_version(self):

        return ip_address(self.source).version

    @property
    def average_packet_size(self):

        return self.byte_count / self.packet_count

    @property
    def protocol_distribution(self):

        return {
            "TCP": self.tcp_packets,
            "UDP": self.udp_packets,
            "ICMP": self.icmp_packets,
            "Other": self.other_packets
        }

    @property
    def dominant_protocol(self):

        distribution = self.protocol_distribution

        highest = max(distribution.values())

        dominant = [
            protocol
            for protocol, count in distribution.items()
            if count == highest
        ]

        if len(dominant) > 1:
            return "Mixed"

        return dominant[0]

    @property
    def is_self_connection(self):

        return self.source == self.destination

    def to_dict(self):

        return {
            "source": self.source,
            "destination": self.destination,
            "ip_version": self.ip_version,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "average_packet_size":
                self.average_packet_size,
            "protocol_distribution":
                self.protocol_distribution,
            "dominant_protocol":
                self.dominant_protocol,
            "is_self_connection":
                self.is_self_connection
        }
