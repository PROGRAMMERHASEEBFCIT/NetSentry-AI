"""Extract traffic and security features from capture files."""

import csv
from functools import lru_cache

from core.resource_limits import (
    ResourceLimits,
    DEFAULT_RESOURCE_LIMITS
)

from core.resource_errors import ResourceLimitExceeded

from monitoring.bounded_subprocess import (
    BoundedSubprocessReader
)

from collections import Counter, defaultdict
from ipaddress import ip_address
from io import StringIO

from monitoring.traffic_collector import TrafficCollector
from monitoring.traffic_metrics import TrafficMetrics
from intelligence.security_features import SecurityFeatures

from topology.topology_collector import TopologyCollector
from topology.topology_limits import (
    TopologyLimits,
    DEFAULT_TOPOLOGY_LIMITS
)


class FeatureExtractor:

    def __init__(self, limits=None, topology_limits=None):

        if limits is None:
            limits = DEFAULT_RESOURCE_LIMITS

        if not isinstance(limits, ResourceLimits):
            raise TypeError("Invalid resource limits.")

        self.limits = limits

        if topology_limits is None:

            topology_limits = DEFAULT_TOPOLOGY_LIMITS

        if not isinstance(topology_limits, TopologyLimits):

            raise TypeError("Invalid topology limits.")

        self.topology_limits = topology_limits

        self._reader = BoundedSubprocessReader(limits)

    @staticmethod
    def _enforce_limit(resource, observed, limit):

        if observed > limit:

            raise ResourceLimitExceeded(
                resource,
                limit,
                observed
            )

    FIELDS = (
        "frame.len",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "tcp.dstport",
        "udp.dstport",
        "tcp.flags.syn",
        "tcp.flags.ack",
        "icmp.type",
        "icmpv6.type"
    )

    @staticmethod
    def parse_flag(value):

        value = value.strip().lower()

        if value in ("1", "true"):
            return True

        if value in ("0", "false", ""):
            return False

        raise ValueError("Unsupported TCP flag value.")

    @staticmethod
    def normalize_address(value, version):

        if not value:
            return ""

        address = ip_address(value)

        if address.version != version:
            raise ValueError("Unexpected IP address version.")

        return str(address)

    def analyze(self, capture_path, duration_seconds):

        path = TrafficCollector._validate_capture_file(
            capture_path
        )

        TrafficMetrics(0, 0, duration_seconds)

        executable = TrafficCollector._find_tshark()

        command = [
            executable,
            "-n",
            "-r", str(path),
            "-T", "fields",
            "-E", "header=n",
            "-E", "occurrence=f",
            "-E", "separator=,",
            "-E", "quote=d"
        ]

        for field in self.FIELDS:

            command.extend(["-e", field])

        with self._reader.open_lines(command) as lines:

            return self.parse_lines(
                lines,
                duration_seconds
            )

    def parse_output(self, output, duration_seconds):

        if not isinstance(output, str):

            raise TypeError("Packet output must be a string.")

        return self.parse_lines(
            StringIO(output),
            duration_seconds
        )

    def _bounded_lines(self, lines):

        output_bytes = 0

        for line in lines:

            if not isinstance(line, str):

                raise TypeError("Packet line must be a string.")

            line_bytes = len(
                line.rstrip("\\r\\n").encode("utf-8")
            )

            self._enforce_limit(
                "subprocess_line_bytes",
                line_bytes,
                self.limits.max_line_bytes
            )

            output_bytes += len(line.encode("utf-8"))

            self._enforce_limit(
                "subprocess_output_bytes",
                output_bytes,
                self.limits.max_output_bytes
            )

            yield line

    def parse_lines(self, lines, duration_seconds):

        TrafficMetrics(0, 0, duration_seconds)

        normalize = lru_cache(
            maxsize=self.limits.address_cache_capacity
        )(self.normalize_address)

        topology_collector = TopologyCollector(
            self.topology_limits
        )

        topology_error = None

        syn_port_entries = 0

        packet_count = 0
        byte_count = 0

        protocols = Counter()
        ip_versions = Counter()

        sources = set()
        destinations = set()

        syn_by_source = Counter()
        syn_ports_by_pair = defaultdict(set)

        initial_syn_packets = 0

        reader = csv.reader(
            self._bounded_lines(lines),
            strict=True
        )

        for row in reader:

            if not row:
                continue

            if len(row) != len(self.FIELDS):

                raise ValueError(
                    "Unexpected packet field count."
                )

            (
                frame_length,
                ipv4_source,
                ipv4_destination,
                ipv6_source,
                ipv6_destination,
                tcp_port,
                udp_port,
                syn,
                ack,
                icmp_type,
                icmpv6_type
            ) = row

            length = int(frame_length)

            if length < 0:
                raise ValueError("Invalid frame length.")

            packet_count += 1

            self._enforce_limit(
                "packet_count",
                packet_count,
                self.limits.max_packets
            )

            byte_count += length

            source = ""
            destination = ""

            if ipv4_source or ipv4_destination:

                ip_versions["ipv4"] += 1

                source = normalize(
                    ipv4_source, 4
                )

                destination = normalize(
                    ipv4_destination, 4
                )

            elif ipv6_source or ipv6_destination:

                ip_versions["ipv6"] += 1

                source = normalize(
                    ipv6_source, 6
                )

                destination = normalize(
                    ipv6_destination, 6
                )

            else:

                ip_versions["non_ip"] += 1

            if source and source not in sources:

                self._enforce_limit(
                    "unique_sources",
                    len(sources) + 1,
                    self.limits.max_unique_sources
                )

                sources.add(source)

            if destination and destination not in destinations:

                self._enforce_limit(
                    "unique_destinations",
                    len(destinations) + 1,
                    self.limits.max_unique_destinations
                )

                destinations.add(destination)

            # Prioritize ICMP to reduce classification of
            # quoted TCP/UDP headers as ordinary traffic.

            if icmp_type or icmpv6_type:

                protocols["icmp"] += 1

                packet_protocol = "ICMP"

            elif tcp_port:

                protocols["tcp"] += 1

                packet_protocol = "TCP"

                port = int(tcp_port)

                if not 0 <= port <= 65535:
                    raise ValueError("Invalid TCP port.")

                syn_flag = self.parse_flag(syn)
                ack_flag = self.parse_flag(ack)

                if (
                    syn.strip()
                    and ack.strip()
                    and syn_flag
                    and not ack_flag
                ):

                    initial_syn_packets += 1

                    if source:

                        syn_by_source[source] += 1

                    if source and destination:

                        pair = (source, destination)

                        if pair not in syn_ports_by_pair:

                            self._enforce_limit(
                                "syn_pairs",
                                len(syn_ports_by_pair) + 1,
                                self.limits.max_syn_pairs
                            )

                        ports = syn_ports_by_pair[pair]

                        if port not in ports:

                            self._enforce_limit(
                                "syn_port_entries",
                                syn_port_entries + 1,
                                self.limits.max_syn_port_entries
                            )

                            ports.add(port)

                            syn_port_entries += 1

            elif udp_port:

                port = int(udp_port)

                if not 0 <= port <= 65535:
                    raise ValueError("Invalid UDP port.")

                protocols["udp"] += 1

                packet_protocol = "UDP"

            else:

                protocols["other"] += 1

                packet_protocol = "Other"

            if topology_collector is not None:

                try:

                    topology_collector.observe(
                        source,
                        destination,
                        packet_protocol,
                        length
                    )

                except ResourceLimitExceeded as error:

                    topology_error = str(error)[:300]

                    topology_collector = None

        metrics = TrafficMetrics(
            packet_count=packet_count,
            byte_count=byte_count,
            duration_seconds=duration_seconds
        )

        topology_snapshot = None

        if topology_collector is not None:

            topology_snapshot = (
                topology_collector.build_snapshot(metrics)
            )

        return SecurityFeatures(
            metrics=metrics,

            topology=topology_snapshot,

            topology_error=topology_error,

            tcp_packets=protocols["tcp"],
            udp_packets=protocols["udp"],
            icmp_packets=protocols["icmp"],
            other_packets=protocols["other"],

            ipv4_packets=ip_versions["ipv4"],
            ipv6_packets=ip_versions["ipv6"],
            non_ip_packets=ip_versions["non_ip"],

            unique_sources=len(sources),
            unique_destinations=len(destinations),

            initial_syn_packets=initial_syn_packets,

            syn_by_source=tuple(
                sorted(syn_by_source.items())
            ),

            syn_ports_by_pair=tuple(
                (
                    source,
                    destination,
                    len(ports)
                )
                for (source, destination), ports
                in sorted(syn_ports_by_pair.items())
            )
        )
