from pathlib import Path
from datetime import datetime
import tarfile
import hashlib
import sys


# Section 1: Project configuration

PROJECT_ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(PROJECT_ROOT))

from version import APP_NAME, APP_VERSION

DIST_DIRECTORY = PROJECT_ROOT / "dist"

DIST_DIRECTORY.mkdir(exist_ok=True)

RELEASE_NAME = f"{APP_NAME.replace(' ', '-')}-{APP_VERSION}"

ARCHIVE_PATH = DIST_DIRECTORY / f"{RELEASE_NAME}.tar.gz"


# Section 2: Approved source directories

SOURCE_DIRECTORIES = [
    "backend",
    "frontend",
    "ai_engine",
    "detection",
    "database",
    "tests"
]

APPROVED_FILES = []


# Section 3: Collect Python source files

for directory in SOURCE_DIRECTORIES:

    for path in (PROJECT_ROOT / directory).rglob("*.py"):

        if "__pycache__" not in path.parts:

            APPROVED_FILES.append(path)


# Section 4: Collect management scripts

for pattern in ("*.sh", "*.py"):

    APPROVED_FILES.extend(
        (PROJECT_ROOT / "scripts").glob(pattern)
    )


# Section 5: Collect application icons

for pattern in ("*.png", "*.svg"):

    APPROVED_FILES.extend(
        (PROJECT_ROOT / "assets" / "icons").glob(pattern)
    )


# Section 6: Collect essential project files

for filename in [
    "requirements.txt",
    "version.py",
    ".gitignore",
    "packaging/netsentry-ai.desktop.in",
    "README.md",
    "LICENSE",
    "PRIVACY.md",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES.md",
    "requirements-dev.txt",
    "documentation/architecture/system_architecture.md",
    "documentation/architecture/monitoring_pipeline.md",
    "documentation/architecture/ai_architecture.md",
    "documentation/guides/installation.md",
    "documentation/guides/user_guide.md",
    "documentation/guides/troubleshooting.md",
    "documentation/guides/uninstallation.md"
]:

    path = PROJECT_ROOT / filename

    if not path.is_file():
        raise RuntimeError(f"Required file missing: {filename}")

    if path.stat().st_size == 0:
        raise RuntimeError(f"Required file empty: {filename}")

    APPROVED_FILES.append(path)


# Section 7: Validate approved files


# Include application screenshots in the release.

screenshot_directory = PROJECT_ROOT / "documentation" / "screenshots"

screenshot_names = [
    "Dashboard.png",
    "Network Analytics.png",
    "Security Center.png",
    "AI Security Assistant.png",
    "History.png",
    "Reports.png",
    "Settings.png"
]

for filename in screenshot_names:
    screenshot = screenshot_directory / filename

    if not screenshot.is_file():
        raise FileNotFoundError(screenshot)

    if screenshot.stat().st_size == 0:
        raise ValueError(f"Empty screenshot: {screenshot}")

    APPROVED_FILES.append(screenshot)

APPROVED_FILES = sorted(set(APPROVED_FILES))

for path in APPROVED_FILES:

    if path.is_symlink():

        raise RuntimeError(
            f"Symbolic link not permitted: {path}"
        )

    if not path.resolve().is_relative_to(PROJECT_ROOT):

        raise RuntimeError(
            f"File outside project: {path}"
        )


# Normalize archive ownership metadata

def normalize_metadata(tar_info):

    tar_info.uid = 0
    tar_info.gid = 0
    tar_info.uname = ""
    tar_info.gname = ""

    return tar_info


# Section 8: Create compressed archive

with tarfile.open(ARCHIVE_PATH, "w:gz") as archive:

    for path in APPROVED_FILES:

        relative_path = path.relative_to(PROJECT_ROOT)

        archive.add(
            path,
            arcname=f"{RELEASE_NAME}/{relative_path}",
            recursive=False,
            filter=normalize_metadata
        )


# Section 9: Generate SHA-256 checksum

checksum = hashlib.sha256(
    ARCHIVE_PATH.read_bytes()
).hexdigest()

checksum_path = ARCHIVE_PATH.with_suffix(
    ARCHIVE_PATH.suffix + ".sha256"
)

checksum_path.write_text(
    f"{checksum}  {ARCHIVE_PATH.name}\n"
)


# Section 10: Display release summary

print("\n" + "=" * 55)

print("NetSentry AI - Release Builder")

print("=" * 55)

print("Release:", RELEASE_NAME)

print("Created:", datetime.now().isoformat())

print("Files included:", len(APPROVED_FILES))

print("Archive size:", ARCHIVE_PATH.stat().st_size, "bytes")

print("Archive:", ARCHIVE_PATH)

print("SHA-256:", checksum)

print("Checksum file:", checksum_path)

print("=" * 55)

print("[PASS] Release archive created.")
