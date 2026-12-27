"""Validated immutable network topology snapshots."""

from dataclasses import dataclass

from monitoring.traffic_metrics import TrafficMetrics

from topology.endpoint import (
    NetworkEndpoint,
    normalize_endpoint
)

from topology.connection import NetworkConnection


@dataclass(frozen=True, slots=True)
class TopologySnapshot:

    metrics: TrafficMetrics

    endpoints: tuple = ()

    connections: tuple = ()

    def __post_init__(self):

        if not isinstance(self.metrics, TrafficMetrics):

            raise TypeError("Invalid traffic metrics.")

        if type(self.endpoints) is not tuple:

            raise TypeError("Endpoints must be a tuple.")

        if type(self.connections) is not tuple:

            raise TypeError("Connections must be a tuple.")

        self._validate_topology()

    def _validate_topology(self):

        endpoint_map = {}

        expected = {}

        for endpoint in self.endpoints:

            if not isinstance(endpoint, NetworkEndpoint):

                raise TypeError("Invalid endpoint record.")

            if endpoint.address in endpoint_map:

                raise ValueError("Duplicate endpoint.")

            endpoint_map[endpoint.address] = endpoint

            expected[endpoint.address] = [0, 0, 0, 0]

        connection_keys = set()

        total_packets = 0

        total_bytes = 0

        for connection in self.connections:

            if not isinstance(
                connection,
                NetworkConnection
            ):

                raise TypeError(
                    "Invalid connection record."
                )

            if connection.key in connection_keys:

                raise ValueError(
                    "Duplicate directed connection."
                )

            connection_keys.add(connection.key)

            if connection.source not in endpoint_map:

                raise ValueError(
                    "Connection source endpoint missing."
                )

            if connection.destination not in endpoint_map:

                raise ValueError(
                    "Connection destination endpoint missing."
                )

            source = expected[connection.source]

            destination = expected[connection.destination]

            source[0] += connection.packet_count

            source[2] += connection.byte_count

            destination[1] += connection.packet_count

            destination[3] += connection.byte_count

            total_packets += connection.packet_count

            total_bytes += connection.byte_count

        if total_packets > self.metrics.packet_count:

            raise ValueError(
                "Mapped packets exceed captured packets."
            )

        if total_bytes > self.metrics.byte_count:

            raise ValueError(
                "Mapped bytes exceed captured bytes."
            )

        if (
            total_packets == self.metrics.packet_count
            and total_bytes != self.metrics.byte_count
        ):

            raise ValueError(
                "Complete packet mapping has inconsistent bytes."
            )

        for address, endpoint in endpoint_map.items():

            observed = [
                endpoint.sent_packets,
                endpoint.received_packets,
                endpoint.sent_bytes,
                endpoint.received_bytes
            ]

            if observed != expected[address]:

                raise ValueError(
                    "Endpoint counters do not match connections."
                )

    @property
    def endpoint_count(self):

        return len(self.endpoints)

    @property
    def connection_count(self):

        return len(self.connections)

    @property
    def mapped_packets(self):

        return sum(
            connection.packet_count
            for connection in self.connections
        )

    @property
    def mapped_bytes(self):

        return sum(
            connection.byte_count
            for connection in self.connections
        )

    @property
    def unmapped_packets(self):

        return (
            self.metrics.packet_count
            - self.mapped_packets
        )

    @property
    def unmapped_bytes(self):

        return (
            self.metrics.byte_count
            - self.mapped_bytes
        )

    @property
    def packet_coverage_percent(self):

        if not self.metrics.packet_count:

            return 0.0

        return (
            self.mapped_packets
            / self.metrics.packet_count
            * 100
        )

    def get_endpoint(self, address):

        address = normalize_endpoint(address)

        for endpoint in self.endpoints:

            if endpoint.address == address:

                return endpoint

        return None

    def get_connection(self, source, destination):

        key = (
            normalize_endpoint(source),
            normalize_endpoint(destination)
        )

        for connection in self.connections:

            if connection.key == key:

                return connection

        return None

    def top_endpoints(self, limit=10):

        if type(limit) is not int or limit < 1:

            raise ValueError("Invalid endpoint limit.")

        return tuple(
            sorted(
                self.endpoints,
                key=lambda endpoint: (
                    -endpoint.total_bytes,
                    endpoint.address
                )
            )[:limit]
        )

    def top_connections(self, limit=10):

        if type(limit) is not int or limit < 1:

            raise ValueError("Invalid connection limit.")

        return tuple(
            sorted(
                self.connections,
                key=lambda connection: (
                    -connection.byte_count,
                    connection.key
                )
            )[:limit]
        )

    def to_dict(self):

        return {
            "metrics": self.metrics.to_dict(),
            "endpoint_count": self.endpoint_count,
            "connection_count": self.connection_count,
            "mapped_packets": self.mapped_packets,
            "mapped_bytes": self.mapped_bytes,
            "unmapped_packets": self.unmapped_packets,
            "unmapped_bytes": self.unmapped_bytes,
            "packet_coverage_percent":
                self.packet_coverage_percent,
            "endpoints": [
                endpoint.to_dict()
                for endpoint in self.endpoints
            ],
            "connections": [
                connection.to_dict()
                for connection in self.connections
            ]
        }
