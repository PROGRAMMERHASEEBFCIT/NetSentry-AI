from pathlib import Path

# Section 1: Project paths

project_root = Path(__file__).resolve().parent.parent

capture_directory = project_root / "network_capture"

default_capture = capture_directory / "sample.pcapng"


# Section 2: Resolve and validate capture path


def resolve_capture_path(capture_path=None):

    if capture_path is None:

        path = default_capture

    else:

        path = Path(capture_path).expanduser()

        if not path.is_absolute():

            path = project_root / path

    path = path.resolve()

    # Section 3: Validate file existence

    if not path.is_file():

        raise FileNotFoundError(f"Capture file not found: {path}")

    # Section 4: Validate file extension

    if path.suffix.lower() not in (".pcap", ".pcapng"):

        raise ValueError("Unsupported capture file format.")

    # Section 5: Return validated path

    return path


# Section 6: Independent testing

if __name__ == "__main__":

    print("Default capture:")

    print(resolve_capture_path())

    print("\nEnter a capture path:")

    user_path = input().strip()

    try:

        print(resolve_capture_path(user_path))

    except Exception as error:

        print("Capture Path Error:", error)
