import json

from database.db_manager import get_connection

# Section 1: Retrieve monitoring sessions


def get_sessions(limit=10):

    connection = get_connection()

    try:

        connection.row_factory = __import__("sqlite3").Row

        cursor = connection.cursor()

        cursor.execute(
            """

            SELECT *
            FROM monitoring_sessions
            ORDER BY session_id DESC
            LIMIT ?

        """,
            (limit,),
        )

        sessions = cursor.fetchall()

        return [dict(session) for session in sessions]

    finally:

        connection.close()


# Section 2: Retrieve security alerts


def get_alerts(session_id):

    connection = get_connection()

    try:

        connection.row_factory = __import__("sqlite3").Row

        cursor = connection.cursor()

        cursor.execute(
            """

            SELECT *
            FROM security_alerts
            WHERE session_id = ?
            ORDER BY alert_id

        """,
            (session_id,),
        )

        alerts = []

        for row in cursor.fetchall():

            alert = dict(row)

            alert["details"] = json.loads(alert["details"])

            alerts.append(alert)

        return alerts

    finally:

        connection.close()


# Section 3: Retrieve protocol statistics


def get_protocols(session_id):

    connection = get_connection()

    try:

        cursor = connection.cursor()

        cursor.execute(
            """

            SELECT protocol, packet_count
            FROM protocol_statistics
            WHERE session_id = ?
            ORDER BY packet_count DESC

        """,
            (session_id,),
        )

        protocols = {}

        for protocol, count in cursor.fetchall():

            protocols[protocol] = count

        return protocols

    finally:

        connection.close()


# Section 4: Standalone execution

if __name__ == "__main__":

    print("==================================")
    print("        NetSentry AI")
    print("     Historical Intelligence")
    print("==================================")

    sessions = get_sessions()

    print("\n===== MONITORING HISTORY =====")

    for session in sessions:

        print("\nSession ID:", session["session_id"])
        print("Timestamp:", session["timestamp"])
        print("Total Packets:", session["total_packets"])
        print("Total Bytes:", session["total_bytes"])
        print("Total Alerts:", session["total_alerts"])
        print("Status:", session["security_status"])

    # Retrieve latest session

    if sessions:

        latest_id = sessions[0]["session_id"]

        print("\n===== LATEST SESSION =====")

        print("Session ID:", latest_id)

        print("\n===== SECURITY ALERTS =====")

        alerts = get_alerts(latest_id)

        for alert in alerts:

            print("Alert:", alert["alert_type"])
            print("Severity:", alert["severity"])
            print("Evidence:", alert["details"])

        print("\n===== PROTOCOL STATISTICS =====")

        protocols = get_protocols(latest_id)

        for protocol, count in protocols.items():

            print(protocol, ":", count)

    else:

        print("No monitoring sessions available.")

    print("\n==================================")
