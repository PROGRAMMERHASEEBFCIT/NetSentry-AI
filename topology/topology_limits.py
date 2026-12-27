"""Resource protection configuration for network topology."""

from dataclasses import dataclass, fields

from core.resource_errors import ResourceLimitExceeded


@dataclass(frozen=True, slots=True)
class TopologyLimits:

    max_endpoints: int = 10000

    max_connections: int = 25000

    max_endpoint_query: int = 1000

    max_connection_query: int = 2000

    max_visual_endpoints: int = 200

    max_visual_connections: int = 500

    max_persistent_endpoints: int = 100000

    max_persistent_connections: int = 250000

    def __post_init__(self):

        for field in fields(self):

            value = getattr(self, field.name)

            if type(value) is not int or value < 1:

                raise ValueError(
                    f"{field.name} must be a positive integer."
                )

        if self.max_visual_endpoints > self.max_endpoint_query:

            raise ValueError(
                "Visual endpoint limit exceeds query limit."
            )

        if self.max_visual_connections > self.max_connection_query:

            raise ValueError(
                "Visual connection limit exceeds query limit."
            )

    @staticmethod
    def _check(resource, observed, limit):

        if type(observed) is not int or observed < 0:

            raise ValueError(
                "Observed count must be a non-negative integer."
            )

        if observed > limit:

            raise ResourceLimitExceeded(
                resource,
                limit,
                observed
            )

    def check_endpoints(self, observed):

        self._check(
            "topology_endpoints",
            observed,
            self.max_endpoints
        )

    def check_connections(self, observed):

        self._check(
            "topology_connections",
            observed,
            self.max_connections
        )

    def check_endpoint_query(self, requested):

        if type(requested) is not int or requested < 1:

            raise ValueError("Invalid endpoint query size.")

        self._check(
            "topology_endpoint_query",
            requested,
            self.max_endpoint_query
        )

    def check_connection_query(self, requested):

        if type(requested) is not int or requested < 1:

            raise ValueError("Invalid connection query size.")

        self._check(
            "topology_connection_query",
            requested,
            self.max_connection_query
        )

    def check_visual_endpoints(self, observed):

        self._check(
            "topology_visual_endpoints",
            observed,
            self.max_visual_endpoints
        )

    def check_visual_connections(self, observed):

        self._check(
            "topology_visual_connections",
            observed,
            self.max_visual_connections
        )

    def check_persistent_endpoints(self, observed):

        self._check(
            "persistent_topology_endpoints",
            observed,
            self.max_persistent_endpoints
        )

    def check_persistent_connections(self, observed):

        self._check(
            "persistent_topology_connections",
            observed,
            self.max_persistent_connections
        )

    def to_dict(self):

        return {
            field.name: getattr(self, field.name)
            for field in fields(self)
        }


DEFAULT_TOPOLOGY_LIMITS = TopologyLimits()
