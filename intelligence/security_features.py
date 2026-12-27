"""Structured security features for continuous monitoring."""

from dataclasses import dataclass
from ipaddress import ip_address

from monitoring.traffic_metrics import TrafficMetrics

from topology.topology_snapshot import TopologySnapshot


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

    topology: TopologySnapshot | None = None

    topology_error: str | None = None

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

        self._validate_syn_features()

        if self.topology is not None:

            if not isinstance(
                self.topology,
                TopologySnapshot
            ):

                raise TypeError("Invalid topology snapshot.")

            if self.topology.metrics != self.metrics:

                raise ValueError(
                    "Topology and security metrics differ."
                )

        if self.topology_error is not None:

            if (
                not isinstance(self.topology_error, str)
                or not self.topology_error.strip()
                or len(self.topology_error) > 300
            ):

                raise ValueError("Invalid topology error.")

            if self.topology is not None:

                raise ValueError(
                    "Topology snapshot and error cannot coexist."
                )

    @staticmethod
    def _validate_address(address):

        if not isinstance(address, str) or not address:

            raise ValueError("Invalid SYN endpoint.")

        normalized = str(ip_address(address))

        if normalized != address:

            raise ValueError(
                "SYN endpoint must be normalized."
            )

    def _validate_syn_features(self):

        if type(self.syn_by_source) is not tuple:

            raise TypeError(
                "SYN source records must be a tuple."
            )

        if type(self.syn_ports_by_pair) is not tuple:

            raise TypeError(
                "SYN pair records must be a tuple."
            )

        source_counts = {}

        for entry in self.syn_by_source:

            if type(entry) is not tuple or len(entry) != 2:

                raise ValueError(
                    "Invalid SYN source record."
                )

            source, count = entry

            self._validate_address(source)

            if type(count) is not int or count < 1:

                raise ValueError(
                    "Invalid SYN source count."
                )

            if source in source_counts:

                raise ValueError(
                    "Duplicate SYN source."
                )

            source_counts[source] = count

        if sum(source_counts.values()) > self.initial_syn_packets:

            raise ValueError(
                "SYN source totals exceed initial SYN packets."
            )

        pairs = set()

        total_ports = 0

        ports_by_source = {}

        for entry in self.syn_ports_by_pair:

            if type(entry) is not tuple or len(entry) != 3:

                raise ValueError(
                    "Invalid SYN pair record."
                )

            source, destination, count = entry

            self._validate_address(source)

            self._validate_address(destination)

            if type(count) is not int or not 1 <= count <= 65536:

                raise ValueError(
                    "Invalid distinct port count."
                )

            pair = (source, destination)

            if pair in pairs:

                raise ValueError(
                    "Duplicate SYN endpoint pair."
                )

            pairs.add(pair)

            total_ports += count

            ports_by_source[source] = (
                ports_by_source.get(source, 0) + count
            )

        if total_ports > self.initial_syn_packets:

            raise ValueError(
                "Distinct SYN ports exceed initial SYN packets."
            )

        for source, count in ports_by_source.items():

            if source in source_counts:

                if count > source_counts[source]:

                    raise ValueError(
                        "Distinct ports exceed source SYN count."
                    )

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
