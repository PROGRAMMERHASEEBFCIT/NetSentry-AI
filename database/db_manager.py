import sqlite3
import json
from pathlib import Path

from database.connection_manager import (
    create_connection,
    configure_database
)

# Section 1: Database location

project_root = Path(__file__).resolve().parent.parent

database_path = project_root / "database" / "netsentry.db"


# Section 2: Database connection


def get_connection():
    return create_connection(database_path)


# Section 3: Initialize database


def initialize_database():

    configure_database(database_path)

    connection = get_connection()

    cursor = connection.cursor()

    try:

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS monitoring_sessions (

                session_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                capture_file TEXT NOT NULL,
                total_packets INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                total_alerts INTEGER NOT NULL,
                security_status TEXT NOT NULL

            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (

                alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                details TEXT NOT NULL,

                FOREIGN KEY (session_id)
                REFERENCES monitoring_sessions(session_id)

            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS protocol_statistics (

                statistic_id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                packet_count INTEGER NOT NULL,

                FOREIGN KEY (session_id)
                REFERENCES monitoring_sessions(session_id)

            )
        """)

        connection.commit()

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()

    # Apply versioned database migrations.
    from database.migration_manager import run_migrations

    run_migrations(database_path)


# Section 4: Save monitoring session


def save_session(report):

    packets = report["network_analysis"]["packet_analysis"]

    security = report["security_summary"]

    connection = get_connection()

    cursor = connection.cursor()

    try:

        cursor.execute(
            """

            INSERT INTO monitoring_sessions (

                timestamp,
                capture_file,
                total_packets,
                total_bytes,
                total_alerts,
                security_status

            )

            VALUES (?, ?, ?, ?, ?, ?)

        """,
            (
                report["timestamp"],
                report["capture_file"],
                packets["total_packets"],
                packets["total_bytes"],
                security["total_alerts"],
                security["status"],
            ),
        )

        session_id = cursor.lastrowid

        # Section 5: Store security alerts

        for alert in security["alerts"]:

            cursor.execute(
                """

                INSERT INTO security_alerts (

                    session_id,
                    alert_type,
                    severity,
                    details

                )

                VALUES (?, ?, ?, ?)

            """,
                (session_id, alert["type"], alert["severity"], json.dumps(alert)),
            )

        # Section 6: Store protocol statistics

        protocol_distribution = packets["protocol_distribution"]

        for protocol, count in protocol_distribution.items():

            cursor.execute(
                """

                INSERT INTO protocol_statistics (

                    session_id,
                    protocol,
                    packet_count

                )

                VALUES (?, ?, ?)

            """,
                (session_id, protocol, count),
            )

        # Section 7: Commit complete transaction

        connection.commit()

        return session_id

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()


# Section 8: Standalone execution

if __name__ == "__main__":

    from backend.report_manager import generate_report

    initialize_database()

    report = generate_report()

    session_id = save_session(report)

    packets = report["network_analysis"]["packet_analysis"]

    print("==================================")
    print("        NetSentry AI")
    print("     Database Integration")
    print("==================================")

    print("Session saved successfully.")

    print("Session ID:", session_id)

    print("Security Alerts Saved:", report["security_summary"]["total_alerts"])

    print("Protocol Records Saved:", len(packets["protocol_distribution"]))

    print("Database Location:", database_path)

    print("==================================")
