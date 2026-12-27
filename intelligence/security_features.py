"""Structured security features for continuous monitoring."""

from dataclasses import dataclass

from monitoring.traffic_metrics import TrafficMetrics


@dataclass(frozen=True, slots=True)
class SecurityFeatures:

    metrics: TrafficMetrics

    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0
    other_packets: int = 0

    ipv4_packets: int = 0
    ipv6_packets: int = 0
    non_ip_packets: int = 0

    unique_sources: int = 0
    unique_destinations: int = 0

    initial_syn_packets: int = 0

    syn_by_source: tuple = ()
    syn_ports_by_pair: tuple = ()

    def __post_init__(self):

        if not isinstance(self.metrics, TrafficMetrics):
            raise TypeError("Invalid traffic metrics.")

        counts = (
            self.tcp_packets,
            self.udp_packets,
            self.icmp_packets,
            self.other_packets,
            self.ipv4_packets,
            self.ipv6_packets,
            self.non_ip_packets,
            self.unique_sources,
            self.unique_destinations,
            self.initial_syn_packets
        )

        for count in counts:

            if type(count) is not int or count < 0:
                raise ValueError("Invalid feature count.")

        protocol_total = (
            self.tcp_packets
            + self.udp_packets
            + self.icmp_packets
            + self.other_packets
        )

        if protocol_total != self.metrics.packet_count:
            raise ValueError("Protocol counts do not match.")

        ip_total = (
            self.ipv4_packets
            + self.ipv6_packets
            + self.non_ip_packets
        )

        if ip_total != self.metrics.packet_count:
            raise ValueError("IP version counts do not match.")

        if self.initial_syn_packets > self.tcp_packets:
            raise ValueError("Invalid SYN packet count.")

        if self.unique_sources > self.metrics.packet_count:
            raise ValueError("Invalid source count.")

        if self.unique_destinations > self.metrics.packet_count:
            raise ValueError("Invalid destination count.")

    @property
    def icmp_packets_per_second(self):

        return (
            self.icmp_packets
            / self.metrics.duration_seconds
        )

    @property
    def syn_packets_per_second(self):

        return (
            self.initial_syn_packets
            / self.metrics.duration_seconds
        )

    @property
    def bandwidth_mbps(self):

        return self.metrics.bits_per_second / 1_000_000

    def to_dict(self):

        return {
            **self.metrics.to_dict(),

            "tcp_packets": self.tcp_packets,
            "udp_packets": self.udp_packets,
            "icmp_packets": self.icmp_packets,
            "other_packets": self.other_packets,

            "ipv4_packets": self.ipv4_packets,
            "ipv6_packets": self.ipv6_packets,
            "non_ip_packets": self.non_ip_packets,

            "unique_sources": self.unique_sources,
            "unique_destinations": self.unique_destinations,

            "initial_syn_packets": self.initial_syn_packets,

            "icmp_packets_per_second":
                self.icmp_packets_per_second,

            "syn_packets_per_second":
                self.syn_packets_per_second,

            "bandwidth_mbps": self.bandwidth_mbps,

            "syn_by_source": dict(self.syn_by_source),

            "syn_ports_by_pair": [
                {
                    "source": source,
                    "destination": destination,
                    "distinct_ports": count
                }
                for source, destination, count
                in self.syn_ports_by_pair
            ]
        }
