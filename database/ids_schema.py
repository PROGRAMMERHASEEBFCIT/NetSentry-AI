"""Versioned schema for persistent IDS intelligence."""


IDS_SCHEMA = (

    """
    CREATE TABLE ids_executions (

        execution_id INTEGER PRIMARY KEY AUTOINCREMENT,

        evidence_id TEXT NOT NULL UNIQUE
            CHECK (length(evidence_id) BETWEEN 1 AND 256),

        evidence_hash TEXT NOT NULL UNIQUE
            CHECK (
                length(evidence_hash) = 64
                AND evidence_hash NOT GLOB '*[^0-9a-f]*'
            ),

        engine TEXT NOT NULL
            CHECK (engine = 'suricata'),

        engine_version TEXT NOT NULL
            CHECK (length(engine_version) BETWEEN 1 AND 64),

        started_at TEXT NOT NULL,

        completed_at TEXT NOT NULL,

        status TEXT NOT NULL DEFAULT 'completed'
            CHECK (status = 'completed'),

        evidence_bytes INTEGER NOT NULL
            CHECK (evidence_bytes >= 0),

        total_lines INTEGER NOT NULL
            CHECK (total_lines >= 0),

        total_events INTEGER NOT NULL
            CHECK (total_events >= 0),

        malformed_events INTEGER NOT NULL
            CHECK (malformed_events >= 0),

        blank_lines INTEGER NOT NULL
            CHECK (blank_lines >= 0),

        candidate_alerts INTEGER NOT NULL
            CHECK (candidate_alerts >= 0),

        normalized_alerts INTEGER NOT NULL
            CHECK (normalized_alerts >= 0),

        rejected_alerts INTEGER NOT NULL
            CHECK (rejected_alerts >= 0),

        duplicate_alerts INTEGER NOT NULL
            CHECK (duplicate_alerts >= 0),

        total_alerts INTEGER NOT NULL
            CHECK (total_alerts >= 0),

        CHECK (completed_at >= started_at),

        CHECK (
            total_lines =
                total_events
                + malformed_events
                + blank_lines
        ),

        CHECK (candidate_alerts <= total_events),

        CHECK (
            candidate_alerts =
                normalized_alerts + rejected_alerts
        ),

        CHECK (
            normalized_alerts =
                total_alerts + duplicate_alerts
        ),

        UNIQUE (execution_id, evidence_id)

    ) STRICT
    """,

    """
    CREATE TABLE ids_alerts (

        alert_id INTEGER PRIMARY KEY AUTOINCREMENT,

        execution_id INTEGER NOT NULL,

        engine TEXT NOT NULL
            CHECK (engine = 'suricata'),

        signature_id INTEGER NOT NULL
            CHECK (
                signature_id BETWEEN 1 AND 4294967295
            ),

        signature_revision INTEGER
            CHECK (
                signature_revision BETWEEN 0 AND 4294967295
            ),

        signature TEXT NOT NULL
            CHECK (length(signature) BETWEEN 1 AND 2048),

        category TEXT
            CHECK (length(category) BETWEEN 1 AND 512),

        severity TEXT NOT NULL
            CHECK (
                severity IN (
                    'critical',
                    'high',
                    'medium',
                    'low',
                    'informational',
                    'unclassified'
                )
            ),

        original_severity INTEGER
            CHECK (
                original_severity BETWEEN 0 AND 4294967295
            ),

        timestamp TEXT NOT NULL,

        source_ip TEXT
            CHECK (length(source_ip) BETWEEN 1 AND 45),

        destination_ip TEXT
            CHECK (length(destination_ip) BETWEEN 1 AND 45),

        source_port INTEGER
            CHECK (source_port BETWEEN 0 AND 65535),

        destination_port INTEGER
            CHECK (destination_port BETWEEN 0 AND 65535),

        protocol TEXT
            CHECK (length(protocol) BETWEEN 1 AND 32),

        application_protocol TEXT
            CHECK (
                length(application_protocol)
                BETWEEN 1 AND 64
            ),

        flow_id TEXT
            CHECK (
                length(flow_id) BETWEEN 1 AND 20
                AND flow_id NOT GLOB '*[^0-9]*'
                AND (
                    length(flow_id) < 20
                    OR flow_id <= '18446744073709551615'
                )
                AND (
                    flow_id = '0'
                    OR substr(flow_id, 1, 1) != '0'
                )
            ),

        packet_number INTEGER
            CHECK (packet_number > 0),

        action TEXT
            CHECK (length(action) BETWEEN 1 AND 64),

        evidence_id TEXT NOT NULL
            CHECK (length(evidence_id) BETWEEN 1 AND 256),

        line_number INTEGER NOT NULL
            CHECK (line_number > 0),

        fingerprint TEXT NOT NULL
            CHECK (
                length(fingerprint) = 64
                AND fingerprint NOT GLOB '*[^0-9a-f]*'
            ),

        created_at TEXT NOT NULL,

        UNIQUE (execution_id, fingerprint),

        UNIQUE (execution_id, line_number),

        FOREIGN KEY (execution_id, evidence_id)
            REFERENCES ids_executions(
                execution_id,
                evidence_id
            )
            ON DELETE CASCADE

    ) STRICT
    """,

    """
    CREATE INDEX idx_ids_executions_completed_at
    ON ids_executions (
        completed_at DESC,
        execution_id DESC
    )
    """,

    """
    CREATE INDEX idx_ids_alerts_execution_timestamp
    ON ids_alerts (
        execution_id,
        timestamp DESC,
        alert_id DESC
    )
    """,

    """
    CREATE INDEX idx_ids_alerts_severity
    ON ids_alerts (
        severity,
        timestamp DESC
    )
    """,

    """
    CREATE INDEX idx_ids_alerts_source
    ON ids_alerts (
        source_ip,
        timestamp DESC
    )
    """,

    """
    CREATE INDEX idx_ids_alerts_destination
    ON ids_alerts (
        destination_ip,
        timestamp DESC
    )
    """,

    """
    CREATE INDEX idx_ids_alerts_signature
    ON ids_alerts (
        signature_id,
        timestamp DESC
    )
    """,

    """
    CREATE INDEX idx_ids_alerts_timestamp
    ON ids_alerts (
        timestamp DESC,
        alert_id DESC
    )
    """

)
