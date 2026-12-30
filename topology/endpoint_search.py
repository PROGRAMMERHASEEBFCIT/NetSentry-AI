"""Search observed endpoints in a topology graph."""

import ipaddress

import networkx as nx


class EndpointSearchEngine:
    """Locate endpoints without modifying the graph."""

    def search(self, graph, query):

        if not isinstance(graph, nx.DiGraph):
            raise TypeError("Expected a directed topology graph.")

        if not isinstance(query, str):
            raise TypeError("Search query must be a string.")

        query = query.strip().lower()

        if not query:
            return []

        # Try an exact IP address match first.
        try:
            normalized = str(ipaddress.ip_address(query))

        except ValueError:
            normalized = None

        if normalized is not None and normalized in graph:
            return [normalized]

        # Otherwise, perform partial address matching.
        matches = []

        for address in graph.nodes:

            if query in address.lower():
                matches.append(address)

        return sorted(
            matches,
            key=lambda address: (
                not address.lower().startswith(query),
                address.lower()
            )
        )
