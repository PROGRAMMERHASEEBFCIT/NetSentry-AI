"""Extract traffic and security features from capture files."""

import csv
import subprocess

from collections import Counter, defaultdict
from ipaddress import ip_address
from io import StringIO

from monitoring.traffic_collector import TrafficCollector
from monitoring.traffic_metrics import TrafficMetrics
from intelligence.security_features import SecurityFeatures


class FeatureExtractor:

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

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=30,
            shell=False
        )

        if result.returncode != 0:

            raise RuntimeError(
                "Security feature extraction failed: "
                + result.stderr.strip()[:300]
            )

        return self.parse_output(
            result.stdout,
            duration_seconds
        )

    def parse_output(self, output, duration_seconds):

        TrafficMetrics(0, 0, duration_seconds)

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
            StringIO(output),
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
            byte_count += length

            source = ""
            destination = ""

            if ipv4_source or ipv4_destination:

                ip_versions["ipv4"] += 1

                source = self.normalize_address(
                    ipv4_source, 4
                )

                destination = self.normalize_address(
                    ipv4_destination, 4
                )

            elif ipv6_source or ipv6_destination:

                ip_versions["ipv6"] += 1

                source = self.normalize_address(
                    ipv6_source, 6
                )

                destination = self.normalize_address(
                    ipv6_destination, 6
                )

            else:

                ip_versions["non_ip"] += 1

            if source:
                sources.add(source)

            if destination:
                destinations.add(destination)

            # Prioritize ICMP to reduce classification of
            # quoted TCP/UDP headers as ordinary traffic.

            if icmp_type or icmpv6_type:

                protocols["icmp"] += 1

            elif tcp_port:

                protocols["tcp"] += 1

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

                        syn_ports_by_pair[pair].add(port)

            elif udp_port:

                port = int(udp_port)

                if not 0 <= port <= 65535:
                    raise ValueError("Invalid UDP port.")

                protocols["udp"] += 1

            else:

                protocols["other"] += 1

        metrics = TrafficMetrics(
            packet_count=packet_count,
            byte_count=byte_count,
            duration_seconds=duration_seconds
        )

        return SecurityFeatures(
            metrics=metrics,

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
