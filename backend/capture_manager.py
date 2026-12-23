import subprocess
import time
import uuid

from pathlib import Path
from datetime import datetime

# Section 1: Project paths

project_root = Path(__file__).resolve().parent.parent

capture_directory = project_root / "network_capture"


# Section 2: Generate unique capture filename


def generate_capture_path():

    capture_directory.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    unique_id = uuid.uuid4().hex[:8]

    filename = f"capture_{timestamp}_{unique_id}.pcapng"

    return capture_directory / filename


# Section 3: Count captured packets


def count_packets(capture_path):

    command = ["tshark", "-r", str(capture_path), "-T", "fields", "-e", "frame.number"]

    result = subprocess.run(command, capture_output=True, text=True, timeout=60)

    if result.returncode != 0:

        raise RuntimeError(result.stderr)

    packet_numbers = result.stdout.splitlines()

    return len(packet_numbers)


# Section 4: Start packet capture


def capture_packets(interface, duration=10):

    # Validate input

    if not isinstance(interface, str):

        raise ValueError("Interface must be a string.")

    interface = interface.strip()

    if not interface or interface.startswith("-"):

        raise ValueError("Invalid network interface.")

    if type(duration) is not int:

        raise ValueError("Duration must be an integer.")

    if duration < 1 or duration > 300:

        raise ValueError("Capture duration must be " "between 1 and 300 seconds.")

    # Generate capture filename

    capture_path = generate_capture_path()

    start_timestamp = datetime.now().astimezone().isoformat()

    # Section 5: Build Dumpcap command

    command = [
        "dumpcap",
        "-i",
        interface,
        "-p",
        "-a",
        f"duration:{duration}",
        "-w",
        str(capture_path),
    ]

    # Section 6: Execute packet capture

    start_time = time.perf_counter()

    try:

        result = subprocess.run(
            command, capture_output=True, text=True, timeout=duration + 15
        )

    except subprocess.TimeoutExpired as error:

        raise RuntimeError(
            "Packet capture exceeded its time limit. "
            "A partial capture file may remain."
        ) from error

    execution_time = round(time.perf_counter() - start_time, 2)

    # Section 7: Verify capture success

    if result.returncode != 0:

        raise RuntimeError(f"Packet capture failed:\n{result.stderr}")

    if not capture_path.is_file():

        raise RuntimeError("Capture file was not created.")

    # Section 8: Extract capture statistics

    total_packets = count_packets(capture_path)

    file_size = capture_path.stat().st_size

    end_timestamp = datetime.now().astimezone().isoformat()

    # Section 9: Return capture metadata

    return {
        "status": "Capture completed",
        "interface": interface,
        "requested_duration": duration,
        "execution_time": execution_time,
        "start_timestamp": start_timestamp,
        "end_timestamp": end_timestamp,
        "capture_file": capture_path.name,
        "capture_path": str(capture_path),
        "total_packets": total_packets,
        "file_size_bytes": file_size,
        "capture_output": result.stderr.strip(),
    }


# Section 10: Independent testing

if __name__ == "__main__":

    import json

    print("=" * 50)

    print("NetSentry AI - Live Capture Engine")

    print("=" * 50)

    try:

        interface = input("\nEnter network interface: ").strip()

        duration = int(input("Enter capture duration (seconds): "))

        print(f"\nCapturing traffic on {interface} " f"for {duration} seconds...\n")

        capture_result = capture_packets(interface, duration)

        print(json.dumps(capture_result, indent=4))

    except Exception as error:

        print("Capture Error:", error)

        raise SystemExit(1)
