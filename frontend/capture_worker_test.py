import sys
import argparse

from PySide6.QtCore import QCoreApplication

from frontend.workers.capture_worker import CaptureWorker
from backend.interface_manager import get_active_interfaces


# Section 1: Command-line arguments

parser = argparse.ArgumentParser(
    description="NetSentry AI capture worker integration test"
)

parser.add_argument(
    "--interface",
    required=True,
    help="Authorized network interface to monitor"
)

parser.add_argument(
    "--duration",
    type=int,
    default=10,
    help="Capture duration in seconds (1-300)"
)

args = parser.parse_args()


# Section 2: Validate interface and duration

active_interfaces = [
    interface["name"]
    for interface in get_active_interfaces()
]

if args.interface not in active_interfaces:
    parser.error("Selected interface is not active.")

if not 1 <= args.duration <= 300:
    parser.error("Duration must be between 1 and 300 seconds.")


# Section 3: Initialize Qt application

app = QCoreApplication([sys.argv[0]])

exit_code = 1


# Section 4: Display progress

def display_progress(message):

    print("[PROGRESS]", message)


# Section 5: Display final results

def display_result(result):

    global exit_code

    report = result["report"]

    packets = report["network_analysis"]["packet_analysis"]

    security = report["security_summary"]

    print("\n" + "=" * 50)
    print("MONITORING SESSION COMPLETED")
    print("=" * 50)

    print("Session ID:", result["session_id"])
    print("Capture file:", report["capture_file"])
    print("Total packets:", packets["total_packets"])
    print("Total bytes:", packets["total_bytes"])
    print("Total alerts:", security["total_alerts"])
    print("Security status:", security["status"])
    print("Report path:", result["report_path"])

    print("=" * 50)

    exit_code = 0


# Section 6: Display errors

def display_error(message):

    print("\n[ERROR]", message)


# Section 7: Finish application

def finish_application():

    app.exit(exit_code)


# Section 8: Create background worker

worker = CaptureWorker(
    interface=args.interface,
    duration=args.duration
)


# Section 9: Connect signals

worker.progress_updated.connect(display_progress)

worker.capture_completed.connect(display_result)

worker.error_occurred.connect(display_error)

worker.finished.connect(finish_application)


# Section 10: Start monitoring

print("Starting background monitoring test...")
print("Interface:", args.interface)
print("Duration:", args.duration, "seconds\n")

worker.start()

sys.exit(app.exec())
