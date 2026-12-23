from version import APP_VERSION

from backend.report_manager import generate_report
from backend.report_manager import save_report

from database.db_manager import initialize_database
from database.db_manager import save_session

# Section 1: Main application function


def main():

    print("========================================")
    print(f"          NetSentry AI v{APP_VERSION}")
    print("     Network Security Platform")
    print("========================================")

    try:

        # Section 2: Initialize database

        print("\nInitializing database...")

        initialize_database()

        print("Database ready.")

        # Section 3: Analyze network traffic

        print("\nAnalyzing network traffic...")

        report = generate_report()

        # Section 4: Save JSON report

        report_path = save_report(report)

        # Section 5: Save analysis in SQLite

        session_id = save_session(report)

        # Section 6: Extract analysis results

        packets = report["network_analysis"]["packet_analysis"]

        dns = report["network_analysis"]["dns_analysis"]

        ports = report["network_analysis"]["port_analysis"]

        security = report["security_summary"]

        # Section 7: Network intelligence

        print("\n===== NETWORK INTELLIGENCE =====")

        print("Total Packets:", packets["total_packets"])

        print("Total Traffic:", packets["total_bytes"], "bytes")

        print("TCP Packets:", ports["tcp_packets"])

        print("UDP Packets:", ports["udp_packets"])

        print("DNS Queries:", dns["total_queries"])

        print("Unique Domains:", dns["unique_domains"])

        # Section 8: Security intelligence

        print("\n===== SECURITY INTELLIGENCE =====")

        print("Security Status:", security["status"])

        print("Total Alerts:", security["total_alerts"])

        for alert in security["alerts"]:

            print("\nAlert:", alert["type"])

            print("Severity:", alert["severity"])

        # Section 9: Database information

        print("\n===== DATABASE INFORMATION =====")

        print("Session ID:", session_id)

        print("Database Status: Saved successfully")

        print("Security Alerts Stored:", security["total_alerts"])

        print("Protocol Records Stored:", len(packets["protocol_distribution"]))

        # Section 10: Report information

        print("\n===== REPORT INFORMATION =====")

        print("Report saved:", report_path)

        print("\nAnalysis completed successfully.")

    except Exception as error:

        print("Application Error:", error)

        return 1

    return 0


# Section 11: Application entry point

if __name__ == "__main__":

    raise SystemExit(main())
