"""Deterministic, resource-bounded network graph layout."""

import math

import networkx as nx

from topology.topology_limits import (
    TopologyLimits,
    DEFAULT_TOPOLOGY_LIMITS
)


class TopologyGraphLayout:

    def __init__(
        self,
        limits=None,
        iterations=50,
        seed=42
    ):

        if limits is None:
            limits = DEFAULT_TOPOLOGY_LIMITS

        if not isinstance(limits, TopologyLimits):
            raise TypeError("Invalid topology limits.")

        if type(iterations) is not int:
            raise ValueError("Iterations must be an integer.")

        if not 1 <= iterations <= 200:
            raise ValueError(
                "Iterations must be between 1 and 200."
            )

        if type(seed) is not int:
            raise ValueError("Seed must be an integer.")

        if not 0 <= seed <= 2**32 - 1:
            raise ValueError("Invalid layout seed.")

        self._limits = limits
        self._iterations = iterations
        self._seed = seed

    def calculate(self, graph):

        if (
            not isinstance(graph, nx.DiGraph)
            or graph.is_multigraph()
        ):
            raise TypeError(
                "Expected a simple directed NetworkX graph."
            )

        self._limits.check_visual_endpoints(
            graph.number_of_nodes()
        )

        self._limits.check_visual_connections(
            graph.number_of_edges()
        )

        if graph.number_of_nodes() == 0:
            return {}

        if graph.number_of_nodes() == 1:

            node = next(iter(graph.nodes))

            return {node: (0.0, 0.0)}

        node_count = graph.number_of_nodes()

        optimal_distance = 1.5 / math.sqrt(node_count)

        positions = nx.spring_layout(
            graph,
            seed=self._seed,
            iterations=self._iterations,
            k=optimal_distance,
            weight=None,
            scale=1.0,
            method="force"
        )

        result = {}

        for node, position in positions.items():

            x = float(position[0])
            y = float(position[1])

            if not math.isfinite(x):
                raise ValueError("Invalid horizontal coordinate.")

            if not math.isfinite(y):
                raise ValueError("Invalid vertical coordinate.")

            result[node] = (x, y)

        if set(result) != set(graph.nodes):

            raise RuntimeError(
                "Layout does not cover all graph endpoints."
            )

        return result
