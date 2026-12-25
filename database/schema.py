"""Versioned database schema definitions for NetSentry AI."""


MONITORING_SCHEMA = (

    """
    CREATE TABLE monitoring_runs (

        run_id INTEGER PRIMARY KEY AUTOINCREMENT,

        interface TEXT NOT NULL,

        started_at TEXT NOT NULL,

        ended_at TEXT,

        status TEXT NOT NULL DEFAULT 'running'
            CHECK (
                status IN (
                    'running',
                    'completed',
                    'stopped',
                    'failed',
                    'interrupted'
                )
            ),

        total_packets INTEGER NOT NULL DEFAULT 0
            CHECK (total_packets >= 0),

        total_bytes INTEGER NOT NULL DEFAULT 0
            CHECK (total_bytes >= 0),

        dropped_packets INTEGER
            CHECK (dropped_packets >= 0),

        error_message TEXT

    )
    """,

    """
    CREATE TABLE traffic_metrics (

        metric_id INTEGER PRIMARY KEY AUTOINCREMENT,

        run_id INTEGER NOT NULL,

        window_start TEXT NOT NULL,

        window_end TEXT NOT NULL,

        duration_seconds REAL NOT NULL
            CHECK (duration_seconds > 0),

        packet_count INTEGER NOT NULL
            CHECK (packet_count >= 0),

        byte_count INTEGER NOT NULL
            CHECK (byte_count >= 0),

        packets_per_second REAL NOT NULL
            CHECK (packets_per_second >= 0),

        bits_per_second REAL NOT NULL
            CHECK (bits_per_second >= 0),

        UNIQUE (run_id, window_start),

        FOREIGN KEY (run_id)
            REFERENCES monitoring_runs(run_id)
            ON DELETE CASCADE

    )
    """,

    """
    CREATE INDEX idx_monitoring_runs_started_at
    ON monitoring_runs(started_at)
    """,

    """
    CREATE INDEX idx_monitoring_runs_status
    ON monitoring_runs(status)
    """

)
