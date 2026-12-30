"""Build bounded directed graphs from persistent network topology."""

import networkx as nx

from database import topology_repository

from topology.topology_limits import (
    TopologyLimits,
    DEFAULT_TOPOLOGY_LIMITS
)


class TopologyGraphBuilder:

    def __init__(self, limits=None):

        if limits is None:
            limits = DEFAULT_TOPOLOGY_LIMITS

        if not isinstance(limits, TopologyLimits):
            raise TypeError("Invalid topology limits.")

        self._limits = limits

    def build(self, run_id):

        if type(run_id) is not int or run_id < 1:
            raise ValueError("Invalid monitoring run ID.")

        snapshot = topology_repository.get_graph_snapshot(
            run_id,
            limits=self._limits
        )

        summary = snapshot["summary"]
        endpoints = snapshot["endpoints"]
        connections = snapshot["connections"]

        graph = nx.DiGraph()

        self._limits.check_visual_endpoints(
            len(endpoints)
        )

        for endpoint in endpoints:

            address = endpoint["address"]

            graph.add_node(
                address,
                address=address,
                ip_version=endpoint["ip_version"],
                address_scope=endpoint["address_scope"],
                first_seen=endpoint["first_seen"],
                last_seen=endpoint["last_seen"],
                sent_packets=endpoint["sent_packets"],
                received_packets=endpoint["received_packets"],
                sent_bytes=endpoint["sent_bytes"],
                received_bytes=endpoint["received_bytes"],
                total_packets=(
                    endpoint["sent_packets"]
                    + endpoint["received_packets"]
                ),
                total_bytes=(
                    endpoint["sent_bytes"]
                    + endpoint["received_bytes"]
                )
            )

        for connection in connections:

            if (
                graph.number_of_edges()
                >= self._limits.max_visual_connections
            ):
                break

            source = connection["source"]
            destination = connection["destination"]

            if source not in graph:
                continue

            if destination not in graph:
                continue

            graph.add_edge(
                source,
                destination,
                packet_count=connection["packet_count"],
                byte_count=connection["byte_count"],
                tcp_packets=connection["tcp_packets"],
                udp_packets=connection["udp_packets"],
                icmp_packets=connection["icmp_packets"],
                other_packets=connection["other_packets"],
                first_seen=connection["first_seen"],
                last_seen=connection["last_seen"]
            )

        self._limits.check_visual_connections(
            graph.number_of_edges()
        )

        displayed_packets = sum(
            data["packet_count"]
            for _, _, data in graph.edges(data=True)
        )

        displayed_bytes = sum(
            data["byte_count"]
            for _, _, data in graph.edges(data=True)
        )

        displayed_endpoints = graph.number_of_nodes()
        displayed_connections = graph.number_of_edges()

        omitted_endpoints = (
            summary["endpoint_count"]
            - displayed_endpoints
        )

        omitted_connections = (
            summary["connection_count"]
            - displayed_connections
        )

        graph.graph.update({

            "run_id": run_id,

            "total_endpoints":
                summary["endpoint_count"],

            "total_connections":
                summary["connection_count"],

            "displayed_endpoints":
                displayed_endpoints,

            "displayed_connections":
                displayed_connections,

            "omitted_endpoints":
                omitted_endpoints,

            "omitted_connections":
                omitted_connections,

            "displayed_packets":
                displayed_packets,

            "displayed_bytes":
                displayed_bytes,

            "mapped_packets":
                summary["mapped_packets"],

            "mapped_bytes":
                summary["mapped_bytes"],

            "displayed_packet_percent": (
                displayed_packets
                / summary["mapped_packets"] * 100
                if summary["mapped_packets"] else 0.0
            ),

            "window_coverage_percent":
                summary["window_coverage_percent"],

            "overall_packet_coverage_percent":
                summary["overall_packet_coverage_percent"],

            "truncated": (
                omitted_endpoints > 0
                or omitted_connections > 0
            )
        })

        return nx.freeze(graph)
