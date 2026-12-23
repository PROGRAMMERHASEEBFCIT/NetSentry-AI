from pathlib import Path

from scapy.utils import PcapWriter

# Section 1: Testing directory

PROJECT_ROOT = Path(__file__).resolve().parents[1]

TEST_DIRECTORY = PROJECT_ROOT / "network_capture" / "test_captures"

TEST_DIRECTORY.mkdir(parents=True, exist_ok=True)


# Section 2: Create a valid empty PCAP


def generate_empty_capture():

    path = TEST_DIRECTORY / "empty.pcap"

    writer = PcapWriter(str(path), linktype=1, sync=True)

    writer.close()

    print("Created:", path.name)

    print("File size:", path.stat().st_size, "bytes")


# Section 3: Create a corrupted capture


def generate_corrupted_capture():

    path = TEST_DIRECTORY / "corrupted.pcap"

    path.write_bytes(b"This is not a valid packet capture file.")

    print("Created:", path.name)

    print("File size:", path.stat().st_size, "bytes")


# Section 4: Create unsupported file type


def generate_unsupported_file():

    path = TEST_DIRECTORY / "unsupported.txt"

    path.write_text("NetSentry AI unsupported file test.")

    print("Created:", path.name)


# Section 5: Main function


def main():

    print("=" * 55)

    print("NetSentry AI - Edge Case Generator")

    print("=" * 55)

    generate_empty_capture()

    generate_corrupted_capture()

    generate_unsupported_file()

    print("=" * 55)

    print("Edge-case files generated successfully.")


# Section 6: Entry point

if __name__ == "__main__":

    main()
