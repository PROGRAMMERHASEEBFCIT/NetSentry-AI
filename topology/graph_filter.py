"""Non-destructive filtering of network topology graphs."""

import networkx as nx


class TopologyGraphFilter:
    """Filter observed endpoints by IP version and address scope."""

    VALID_SCOPES = frozenset({
        "private",
        "global",
        "multicast",
        "loopback",
        "link_local",
        "reserved",
        "unspecified",
        "other"
    })

    def apply(self, graph, ip_version=None, address_scope=None):

        if not isinstance(graph, nx.DiGraph):
            raise TypeError("Expected a directed topology graph.")

        if graph.is_multigraph():
            raise TypeError("Multigraphs are not supported.")

        if ip_version is not None:

            if type(ip_version) is not int:
                raise ValueError("Invalid IP version.")

            if ip_version not in (4, 6):
                raise ValueError("Invalid IP version.")

        if address_scope is not None:

            if not isinstance(address_scope, str):
                raise ValueError("Invalid address scope.")

            if address_scope not in self.VALID_SCOPES:
                raise ValueError("Invalid address scope.")

        selected = []

        for address, data in graph.nodes(data=True):

            if ip_version is not None:

                if data["ip_version"] != ip_version:
                    continue

            if address_scope is not None:

                if data["address_scope"] != address_scope:
                    continue

            selected.append(address)

        filtered = graph.subgraph(selected).copy()

        displayed_packets = sum(
            data["packet_count"]
            for _, _, data in filtered.edges(data=True)
        )

        displayed_bytes = sum(
            data["byte_count"]
            for _, _, data in filtered.edges(data=True)
        )

        mapped_packets = graph.graph.get("mapped_packets", 0)

        filtered.graph.update({
            "displayed_endpoints": filtered.number_of_nodes(),
            "displayed_connections": filtered.number_of_edges(),
            "displayed_packets": displayed_packets,
            "displayed_bytes": displayed_bytes,
            "displayed_packet_percent": (
                displayed_packets / mapped_packets * 100
                if mapped_packets else 0.0
            ),
            "omitted_endpoints": (
                graph.graph.get(
                    "total_endpoints",
                    graph.number_of_nodes()
                ) - filtered.number_of_nodes()
            ),
            "omitted_connections": (
                graph.graph.get(
                    "total_connections",
                    graph.number_of_edges()
                ) - filtered.number_of_edges()
            ),
            "filter_active": (
                ip_version is not None
                or address_scope is not None
            ),
            "filter_ip_version": ip_version,
            "filter_address_scope": address_scope,
            "filter_hidden_endpoints": (
                graph.number_of_nodes()
                - filtered.number_of_nodes()
            ),
            "filter_hidden_connections": (
                graph.number_of_edges()
                - filtered.number_of_edges()
            )
        })

        return nx.freeze(filtered)
