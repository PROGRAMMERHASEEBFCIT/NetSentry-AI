"""Database schema for persistent live security alerts."""


LIVE_ALERT_SCHEMA = (

    """
    CREATE TABLE IF NOT EXISTS live_security_alerts (

        alert_id INTEGER PRIMARY KEY AUTOINCREMENT,

        run_id INTEGER NOT NULL,

        window_start TEXT NOT NULL,

        window_end TEXT NOT NULL,

        rule_id TEXT NOT NULL,

        title TEXT NOT NULL,

        severity TEXT NOT NULL CHECK (
            severity IN (
                'informational',
                'low',
                'medium',
                'high',
                'critical'
            )
        ),

        description TEXT NOT NULL,

        observed_value REAL NOT NULL CHECK (
            observed_value >= 0
        ),

        threshold REAL NOT NULL CHECK (
            threshold > 0
        ),

        unit TEXT NOT NULL,

        source TEXT NOT NULL DEFAULT '',

        destination TEXT NOT NULL DEFAULT '',

        created_at TEXT NOT NULL,

        CHECK (window_end > window_start),

        CHECK (observed_value >= threshold),

        FOREIGN KEY (run_id)
            REFERENCES monitoring_runs(run_id)
            ON DELETE CASCADE,

        UNIQUE (
            run_id,
            window_start,
            rule_id,
            source,
            destination
        )
    )
    """,

    """
    CREATE INDEX IF NOT EXISTS
        idx_live_alerts_run_time
    ON live_security_alerts (
        run_id,
        window_start DESC
    )
    """,

    """
    CREATE INDEX IF NOT EXISTS
        idx_live_alerts_severity
    ON live_security_alerts (
        severity,
        created_at DESC
    )
    """

)
