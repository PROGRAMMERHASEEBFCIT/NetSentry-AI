from PySide6.QtCore import QThread, Signal

from backend.capture_manager import capture_packets
from backend.interface_manager import get_interface_addresses

from backend.report_manager import generate_report, save_report

from database.db_manager import initialize_database, save_session

# Section 1: Background capture worker


class CaptureWorker(QThread):

    # Section 2: Define communication signals

    progress_updated = Signal(str)

    capture_completed = Signal(dict)

    error_occurred = Signal(str)

    # Section 3: Initialize worker

    def __init__(self, interface, duration=10):

        super().__init__()

        self.interface = interface

        self.duration = duration

    # Section 4: Execute background operations

    def run(self):

        session_id = None

        try:

            # Stage 1: Capture network traffic

            self.progress_updated.emit(
                f"Capturing traffic on {self.interface} "
                f"for {self.duration} seconds..."
            )

            local_addresses = get_interface_addresses(self.interface)

            capture_result = capture_packets(
                self.interface,
                self.duration
            )

            # Stage 2: Verify captured traffic

            total_packets = capture_result["total_packets"]

            if total_packets == 0:

                raise RuntimeError(
                    "No packets were captured. " "Try another capture session."
                )

            self.progress_updated.emit(f"Captured {total_packets} packets.")

            # Stage 3: Generate security report

            self.progress_updated.emit("Analyzing network traffic...")

            report = generate_report(
                capture_result["capture_path"],
                local_addresses=local_addresses
            )

            # Stage 4: Verify packet count

            analyzed_packets = report["network_analysis"]["packet_analysis"][
                "total_packets"
            ]

            if analyzed_packets != total_packets:

                raise RuntimeError(
                    "Captured and analyzed packet counts " "do not match."
                )

            # Stage 5: Initialize database

            self.progress_updated.emit("Preparing database...")

            initialize_database()

            # Stage 6: Save monitoring session

            self.progress_updated.emit("Saving monitoring session...")

            session_id = save_session(report)

            # Stage 7: Save JSON report

            self.progress_updated.emit("Saving security report...")

            report_path = save_report(report)

            # Stage 8: Prepare final result

            result = {
                "session_id": session_id,
                "capture": capture_result,
                "report": report,
                "report_path": str(report_path),
            }

            # Stage 9: Notify the GUI

            self.progress_updated.emit("Monitoring session completed.")

            self.capture_completed.emit(result)

        # Section 5: Error handling

        except Exception as error:

            message = str(error)

            if session_id is not None:

                message += f"\nDatabase session {session_id} " "was already saved."

            self.error_occurred.emit(message)
