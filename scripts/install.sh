#!/usr/bin/env bash

# NetSentry AI - Automated Installer

set -euo pipefail

umask 077

export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"


# Section 1: Installation paths

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

VENV="$PROJECT_ROOT/venv"

PYTHON="$VENV/bin/python"

SYSTEM_PYTHON="${NETSENTRY_PYTHON:-python3}"

APPLICATION_DIRECTORY="$HOME/.local/share/applications"

DESKTOP_FILE="$APPLICATION_DIRECTORY/netsentry-ai.desktop"

cd "$PROJECT_ROOT"


echo "=========================================="
echo "NetSentry AI - Application Installer"
echo "=========================================="


# Section 2: Prevent root installation

if [ "$(id -u)" -eq 0 ]; then

    echo "[ERROR] Run this installer as a normal user."

    exit 1

fi


# Section 3: Operating system verification

if [ "$(uname -s)" != "Linux" ]; then

    echo "[ERROR] Linux operating system required."

    exit 1

fi

echo "[OK] Linux operating system detected."


# Section 4: System dependencies

MISSING=0

for dependency in tshark dumpcap ip flock; do

    if command -v "$dependency" >/dev/null 2>&1; then

        echo "[OK] $dependency available."

    else

        echo "[ERROR] Missing dependency: $dependency"

        MISSING=1

    fi

done

if [ "$MISSING" -ne 0 ]; then

    echo "Install missing Ubuntu dependencies using:"
    echo "sudo apt install tshark wireshark-common iproute2 util-linux"

    exit 1

fi


# Section 5: Python compatibility

if [ -x "$PYTHON" ]; then

    CHECK_PYTHON="$PYTHON"

else

    CHECK_PYTHON="$SYSTEM_PYTHON"

fi

if ! command -v "$CHECK_PYTHON" >/dev/null 2>&1; then

    echo "[ERROR] Python interpreter not found."

    exit 1

fi

if ! "$CHECK_PYTHON" -c \
    'import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 14) else 1)'; then

    echo "[ERROR] This release requires Python 3.14."

    exit 1

fi

echo "[OK] Compatible Python version."

"$CHECK_PYTHON" --version


# Section 6: Virtual environment

if [ -x "$PYTHON" ]; then

    echo "[OK] Existing virtual environment detected."

else

    echo "[INFO] Creating virtual environment..."

    "$SYSTEM_PYTHON" -m venv "$VENV"

fi


# Section 7: Python dependencies

echo "[INFO] Installing Python dependencies..."

"$PYTHON" -m pip install -r requirements.txt

"$PYTHON" -m pip check

"$PYTHON" -c \
    "import PySide6, pyqtgraph, numpy, reportlab, sqlite3"

echo "[OK] Python dependencies verified."


# Section 8: Application directories

mkdir -p \
    "$PROJECT_ROOT/network_capture" \
    "$PROJECT_ROOT/reports" \
    "$PROJECT_ROOT/logs" \
    "$PROJECT_ROOT/config"

chmod 700 \
    "$PROJECT_ROOT/network_capture" \
    "$PROJECT_ROOT/reports" \
    "$PROJECT_ROOT/logs" \
    "$PROJECT_ROOT/config"

chmod +x "$PROJECT_ROOT/scripts/launch_netsentry.sh"

chmod +x "$PROJECT_ROOT/scripts/check_system.sh"

echo "[OK] Application directories prepared."


# Section 9: Initialize configuration and database

"$PYTHON" -c \
    "from backend.config_manager import load_settings; load_settings()"

"$PYTHON" -c \
    "from database.db_manager import initialize_database; initialize_database()"

echo "[OK] Configuration and database initialized."


# Section 10: Desktop application registration

mkdir -p "$APPLICATION_DIRECTORY"

# Generate a desktop entry for this installation path.

"$PYTHON" - "$PROJECT_ROOT" "$DESKTOP_FILE" <<'PYTHON_CODE'
import sys
from pathlib import Path

root = Path(sys.argv[1])
desktop_file = Path(sys.argv[2])

# Restrict unsupported special characters in installation paths.
if any(c in str(root) for c in '\n\r\t"\\$`%'):
    raise SystemExit("Unsupported characters in installation path.")

content = f"""[Desktop Entry]
Version=1.0
Type=Application
Name=NetSentry AI
GenericName=Network Security Analyzer
Comment=Local AI-powered network security analysis
Exec="{root}/scripts/launch_netsentry.sh"
Icon={root}/assets/icons/netsentry-ai-256.png
Path={root}
Terminal=false
Categories=System;Security;
Keywords=Network;Cybersecurity;AI;Wireshark;Monitoring;
StartupNotify=true
StartupWMClass=NetSentry AI
"""

desktop_file.write_text(content, encoding="utf-8")
desktop_file.chmod(0o644)
PYTHON_CODE

if command -v desktop-file-validate >/dev/null 2>&1; then

    desktop-file-validate "$DESKTOP_FILE"

fi

if command -v update-desktop-database >/dev/null 2>&1; then

    update-desktop-database "$APPLICATION_DIRECTORY"

fi

echo "[OK] Ubuntu desktop entry registered."


# Section 11: Network capture verification

if timeout 10 dumpcap -D >/dev/null 2>&1; then

    echo "[OK] Capture interface enumeration successful."

else

    echo "[WARNING] Network capture permissions need configuration."

fi


# Section 12: Optional AI environment

if command -v ollama >/dev/null 2>&1; then

    echo "[OK] Ollama installation detected."

    echo "The application launcher will check the AI service."

else

    echo "[WARNING] Ollama is not installed."

    echo "NetSentry AI can launch with limited AI functionality."

fi


# Section 13: Final installation verification

echo ""

"$PROJECT_ROOT/scripts/check_system.sh"


echo ""
echo "=========================================="
echo "INSTALLATION COMPLETED"
echo "=========================================="

echo "Application: NetSentry AI"
echo "Location: $PROJECT_ROOT"
echo ""
echo "Search for NetSentry AI in the Ubuntu menu."
echo ""
echo "Alternatively, execute:"
echo "$PROJECT_ROOT/scripts/launch_netsentry.sh"
echo "=========================================="
