"""Bounded passive discovery of IP communication relationships."""


from monitoring.traffic_metrics import TrafficMetrics

from topology.endpoint import (
    NetworkEndpoint,
    normalize_endpoint
)

from topology.connection import NetworkConnection
from topology.topology_snapshot import TopologySnapshot

from topology.topology_limits import (
    TopologyLimits,
    DEFAULT_TOPOLOGY_LIMITS
)


class TopologyCollector:

    PROTOCOL_INDEX = {
        "TCP": 2,
        "UDP": 3,
        "ICMP": 4,
        "Other": 5
    }

    def __init__(self, limits=None):

        if limits is None:

            limits = DEFAULT_TOPOLOGY_LIMITS

        if not isinstance(limits, TopologyLimits):

            raise TypeError("Invalid topology limits.")

        self._limits = limits

        self._endpoints = {}

        self._connections = {}

        self._mapped_packets = 0

        self._mapped_bytes = 0

    def observe(
        self,
        source,
        destination,
        protocol,
        byte_count
    ):
        """Observe one packet with a complete IP pair."""

        if type(byte_count) is not int or byte_count < 0:

            raise ValueError("Invalid packet byte count.")

        if (
            not isinstance(protocol, str)
            or protocol not in self.PROTOCOL_INDEX
        ):

            raise ValueError("Invalid packet protocol.")

        if not isinstance(source, str):

            raise TypeError("Invalid source address.")

        if not isinstance(destination, str):

            raise TypeError("Invalid destination address.")

        if not source or not destination:

            return False

        source = normalize_endpoint(source)

        destination = normalize_endpoint(destination)

        if (":" in source) != (":" in destination):

            raise ValueError(
                "Source and destination IP versions differ."
            )

        key = (source, destination)

        new_addresses = {
            address
            for address in key
            if address not in self._endpoints
        }

        projected_endpoints = (
            len(self._endpoints)
            + len(new_addresses)
        )

        projected_connections = (
            len(self._connections)
            + int(key not in self._connections)
        )

        # Validate capacity before modifying any counters.

        self._limits.check_endpoints(
            projected_endpoints
        )

        self._limits.check_connections(
            projected_connections
        )

        for address in new_addresses:

            self._endpoints[address] = [0, 0, 0, 0]

        if key not in self._connections:

            self._connections[key] = [
                0, 0, 0, 0, 0, 0
            ]

        sender = self._endpoints[source]

        receiver = self._endpoints[destination]

        sender[0] += 1

        sender[2] += byte_count

        receiver[1] += 1

        receiver[3] += byte_count

        edge = self._connections[key]

        edge[0] += 1

        edge[1] += byte_count

        protocol_index = self.PROTOCOL_INDEX[protocol]

        edge[protocol_index] += 1

        self._mapped_packets += 1

        self._mapped_bytes += byte_count

        return True

    @property
    def endpoint_count(self):

        return len(self._endpoints)

    @property
    def connection_count(self):

        return len(self._connections)

    @property
    def mapped_packets(self):

        return self._mapped_packets

    @property
    def mapped_bytes(self):

        return self._mapped_bytes

    def build_snapshot(self, metrics):

        if not isinstance(metrics, TrafficMetrics):

            raise TypeError("Invalid traffic metrics.")

        endpoints = tuple(
            NetworkEndpoint(
                address=address,
                sent_packets=values[0],
                received_packets=values[1],
                sent_bytes=values[2],
                received_bytes=values[3]
            )
            for address, values
            in sorted(self._endpoints.items())
        )

        connections = tuple(
            NetworkConnection(
                source=key[0],
                destination=key[1],
                packet_count=values[0],
                byte_count=values[1],
                tcp_packets=values[2],
                udp_packets=values[3],
                icmp_packets=values[4],
                other_packets=values[5]
            )
            for key, values
            in sorted(self._connections.items())
        )

        return TopologySnapshot(
            metrics=metrics,
            endpoints=endpoints,
            connections=connections
        )
