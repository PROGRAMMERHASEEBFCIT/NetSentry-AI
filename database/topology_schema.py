"""Versioned schema for persistent network topology."""


TOPOLOGY_SCHEMA = (

    """
    CREATE TABLE topology_windows (

        metric_id INTEGER PRIMARY KEY,

        mapped_packets INTEGER NOT NULL
            CHECK (mapped_packets >= 0),

        mapped_bytes INTEGER NOT NULL
            CHECK (mapped_bytes >= 0),

        endpoint_count INTEGER NOT NULL
            CHECK (endpoint_count >= 0),

        connection_count INTEGER NOT NULL
            CHECK (connection_count >= 0),

        created_at TEXT NOT NULL,

        FOREIGN KEY (metric_id)
            REFERENCES traffic_metrics(metric_id)
            ON DELETE CASCADE

    )
    """,

    """
    CREATE TABLE network_endpoints (

        endpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,

        run_id INTEGER NOT NULL,

        address TEXT NOT NULL
            CHECK (length(address) BETWEEN 1 AND 45),

        ip_version INTEGER NOT NULL
            CHECK (ip_version IN (4, 6)),

        address_scope TEXT NOT NULL CHECK (
            address_scope IN (
                'private',
                'global',
                'loopback',
                'multicast',
                'link_local',
                'reserved',
                'unspecified',
                'other'
            )
        ),

        first_seen TEXT NOT NULL,

        last_seen TEXT NOT NULL,

        sent_packets INTEGER NOT NULL DEFAULT 0
            CHECK (sent_packets >= 0),

        received_packets INTEGER NOT NULL DEFAULT 0
            CHECK (received_packets >= 0),

        sent_bytes INTEGER NOT NULL DEFAULT 0
            CHECK (sent_bytes >= 0),

        received_bytes INTEGER NOT NULL DEFAULT 0
            CHECK (received_bytes >= 0),

        CHECK (last_seen >= first_seen),

        CHECK (sent_packets + received_packets > 0),

        CHECK (sent_packets > 0 OR sent_bytes = 0),

        CHECK (
            received_packets > 0 OR received_bytes = 0
        ),

        UNIQUE (run_id, address),

        FOREIGN KEY (run_id)
            REFERENCES monitoring_runs(run_id)
            ON DELETE CASCADE

    )
    """,

    """
    CREATE TABLE network_connections (

        connection_id INTEGER PRIMARY KEY AUTOINCREMENT,

        run_id INTEGER NOT NULL,

        source TEXT NOT NULL,

        destination TEXT NOT NULL,

        first_seen TEXT NOT NULL,

        last_seen TEXT NOT NULL,

        packet_count INTEGER NOT NULL
            CHECK (packet_count > 0),

        byte_count INTEGER NOT NULL
            CHECK (byte_count >= 0),

        tcp_packets INTEGER NOT NULL DEFAULT 0
            CHECK (tcp_packets >= 0),

        udp_packets INTEGER NOT NULL DEFAULT 0
            CHECK (udp_packets >= 0),

        icmp_packets INTEGER NOT NULL DEFAULT 0
            CHECK (icmp_packets >= 0),

        other_packets INTEGER NOT NULL DEFAULT 0
            CHECK (other_packets >= 0),

        CHECK (last_seen >= first_seen),

        CHECK (
            tcp_packets
            + udp_packets
            + icmp_packets
            + other_packets
            = packet_count
        ),

        UNIQUE (run_id, source, destination),

        FOREIGN KEY (run_id)
            REFERENCES monitoring_runs(run_id)
            ON DELETE CASCADE,

        FOREIGN KEY (run_id, source)
            REFERENCES network_endpoints(run_id, address)
            ON DELETE CASCADE,

        FOREIGN KEY (run_id, destination)
            REFERENCES network_endpoints(run_id, address)
            ON DELETE CASCADE

    )
    """,

    """
    CREATE INDEX idx_topology_endpoints_last_seen
    ON network_endpoints (
        run_id,
        last_seen DESC
    )
    """,

    """
    CREATE INDEX idx_topology_endpoints_scope
    ON network_endpoints (
        run_id,
        address_scope
    )
    """,

    """
    CREATE INDEX idx_topology_connections_destination
    ON network_connections (
        run_id,
        destination
    )
    """,

    """
    CREATE INDEX idx_topology_connections_traffic
    ON network_connections (
        run_id,
        byte_count DESC
    )
    """

)
