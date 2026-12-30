"""Extract communication intelligence from observed network graphs."""

import networkx as nx


class CommunicationIntelligence:
    """Generate structured records for displayed relationships."""

    PROTOCOL_FIELDS = {
        "TCP": "tcp_packets",
        "UDP": "udp_packets",
        "ICMP": "icmp_packets",
        "Other": "other_packets"
    }

    def dominant_protocol(self, data):

        counts = {
            protocol: data[field]
            for protocol, field in self.PROTOCOL_FIELDS.items()
        }

        maximum = max(counts.values())

        if maximum == 0:
            return "Unknown"

        leaders = [
            protocol
            for protocol, count in counts.items()
            if count == maximum
        ]

        return leaders[0] if len(leaders) == 1 else "Mixed"

    def build(self, graph, endpoint=None):

        if not isinstance(graph, nx.DiGraph):
            raise TypeError("Expected a directed graph.")

        if graph.is_multigraph():
            raise TypeError("Multigraphs are not supported.")

        if endpoint is not None and endpoint not in graph:
            raise ValueError("Endpoint not found.")

        records = []

        for source, destination, data in graph.edges(data=True):

            if endpoint is not None:

                if endpoint not in (source, destination):
                    continue

            direction = "Observed"

            if endpoint is not None:

                if source == destination == endpoint:
                    direction = "Self"

                elif source == endpoint:
                    direction = "Outgoing"

                else:
                    direction = "Incoming"

            packets = data["packet_count"]
            traffic = data["byte_count"]

            records.append({
                "source": source,
                "destination": destination,
                "packet_count": packets,
                "byte_count": traffic,
                "dominant_protocol": self.dominant_protocol(data),
                "direction": direction,
                "average_packet_size": (
                    traffic / packets if packets else 0.0
                ),
                "first_seen": data.get("first_seen"),
                "last_seen": data.get("last_seen")
            })

        records.sort(
            key=lambda record: (
                -record["byte_count"],
                -record["packet_count"],
                record["source"],
                record["destination"]
            )
        )

        return records
