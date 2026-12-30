"""Generate evidence-based endpoint intelligence tooltips."""

import networkx as nx


def format_traffic(value):

    amount = float(value)

    for unit in ("B", "KB", "MB", "GB", "TB", "PB", "EB"):

        if amount < 1000 or unit == "EB":

            if unit == "B":
                return f"{amount:,.0f} B"

            return f"{amount:,.2f} {unit}"

        amount /= 1000


class EndpointTooltipBuilder:
    """Build readable intelligence from observed topology data."""

    def build(self, graph, address):

        if not isinstance(graph, nx.DiGraph):
            raise TypeError("Expected a directed graph.")

        if graph.is_multigraph():
            raise TypeError("Multigraphs are not supported.")

        if address not in graph:
            raise ValueError("Endpoint not found.")

        data = graph.nodes[address]

        scope = data["address_scope"].replace(
            "_", " "
        ).title()

        return "\n".join([
            "ENDPOINT INTELLIGENCE",
            "─────────────────────────",
            f"IP address: {address}",
            f"IP version: IPv{data['ip_version']}",
            f"Address scope: {scope}",
            "",
            "SESSION TRAFFIC",
            f"Packets sent: {data['sent_packets']:,}",
            f"Packets received: {data['received_packets']:,}",
            f"Sent traffic: {format_traffic(data['sent_bytes'])}",
            f"Received traffic: {format_traffic(data['received_bytes'])}",
            "",
            "DISPLAYED COMMUNICATION",
            f"Incoming links: {graph.in_degree(address):,}",
            f"Outgoing links: {graph.out_degree(address):,}",
            "",
            "OBSERVATION HISTORY",
            f"First seen: {data.get('first_seen') or 'Unavailable'}",
            f"Last seen: {data.get('last_seen') or 'Unavailable'}"
        ])
