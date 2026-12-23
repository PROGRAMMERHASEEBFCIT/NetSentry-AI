from database.db_manager import get_connection
import sqlite3

# Section 1: Database integrity


def test_integrity():

    connection = get_connection()

    try:

        result = connection.execute("PRAGMA integrity_check").fetchall()

        return result == [("ok",)]

    finally:

        connection.close()


# Section 2: Foreign key integrity


def test_foreign_keys():

    connection = get_connection()

    try:

        result = connection.execute("PRAGMA foreign_key_check").fetchall()

        return len(result) == 0

    finally:

        connection.close()


# Section 3: Packet consistency


def test_packet_consistency():

    connection = get_connection()

    try:

        result = connection.execute("""

            SELECT
                m.session_id,
                m.total_packets,
                COALESCE(SUM(p.packet_count), 0)

            FROM monitoring_sessions m

            LEFT JOIN protocol_statistics p
            ON m.session_id = p.session_id

            GROUP BY m.session_id, m.total_packets

            HAVING m.total_packets !=
                   COALESCE(SUM(p.packet_count), 0)

        """).fetchall()

        return result

    finally:

        connection.close()


# Section 4: Alert consistency


def test_alert_consistency():

    connection = get_connection()

    try:

        result = connection.execute("""

            SELECT
                m.session_id,
                m.total_alerts,
                COUNT(a.alert_id)

            FROM monitoring_sessions m

            LEFT JOIN security_alerts a
            ON m.session_id = a.session_id

            GROUP BY m.session_id, m.total_alerts

            HAVING m.total_alerts != COUNT(a.alert_id)

        """).fetchall()

        return result

    finally:

        connection.close()


# Section 5: Foreign key enforcement


def test_invalid_insertion():

    connection = get_connection()

    try:

        connection.execute(
            """

            INSERT INTO security_alerts (

                session_id,
                alert_type,
                severity,
                details

            )

            VALUES (?, ?, ?, ?)

        """,
            (-1, "Test Alert", "Test", "{}"),
        )

        return False

    except sqlite3.IntegrityError:

        return True

    finally:

        connection.rollback()
        connection.close()


# Section 6: Transaction rollback


def test_rollback():

    connection = get_connection()

    try:

        before = connection.execute(
            "SELECT COUNT(*) FROM monitoring_sessions"
        ).fetchone()[0]

        connection.execute(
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
            ("TEST", "test.pcapng", 0, 0, 0, "Test"),
        )

        connection.rollback()

        after = connection.execute(
            "SELECT COUNT(*) FROM monitoring_sessions"
        ).fetchone()[0]

        return before == after

    finally:

        connection.rollback()
        connection.close()


# Section 7: Database optimization


def optimize_database():

    connection = get_connection()

    try:

        connection.execute("""

            CREATE INDEX IF NOT EXISTS
            idx_alert_session

            ON security_alerts(session_id)

        """)

        connection.execute("""

            CREATE INDEX IF NOT EXISTS
            idx_protocol_session

            ON protocol_statistics(session_id)

        """)

        connection.execute("""

            CREATE INDEX IF NOT EXISTS
            idx_session_timestamp

            ON monitoring_sessions(timestamp)

        """)

        connection.commit()

    finally:

        connection.close()


# Section 8: Display test results


def display_result(name, result):

    if result:

        print(name, ": PASS")

    else:

        print(name, ": FAIL")


# Section 9: Execute all tests

if __name__ == "__main__":

    print("==================================")
    print("        NetSentry AI")
    print("     Database Quality Testing")
    print("==================================")

    display_result("Database Integrity", test_integrity())

    display_result("Foreign Key Integrity", test_foreign_keys())

    display_result("Foreign Key Enforcement", test_invalid_insertion())

    display_result("Transaction Rollback", test_rollback())

    print("\nPacket Count Inconsistencies:")

    print(test_packet_consistency())

    print("\nAlert Count Inconsistencies:")

    print(test_alert_consistency())

    optimize_database()

    print("\nDatabase indexes created successfully.")

    print("==================================")
