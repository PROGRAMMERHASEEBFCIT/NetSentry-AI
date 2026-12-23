#!/usr/bin/env bash

# NetSentry AI - Safe Application Uninstaller

set -euo pipefail


# Section 1: Installation paths

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

APPLICATION_DIRECTORY="$HOME/.local/share/applications"

DESKTOP_FILE="$APPLICATION_DIRECTORY/netsentry-ai.desktop"


echo "=========================================="
echo "NetSentry AI - Application Uninstaller"
echo "=========================================="


# Section 2: Prevent root execution

if [ "$(id -u)" -eq 0 ]; then

    echo "[ERROR] Run this script as a normal user."

    exit 1

fi


# Section 3: Check desktop registration

if [ ! -f "$DESKTOP_FILE" ]; then

    echo "[INFO] NetSentry AI is not registered."

    exit 0

fi


# Section 4: Verify installation ownership

EXPECTED_EXEC="Exec=\"$PROJECT_ROOT/scripts/launch_netsentry.sh\""

if ! grep -Fxq "$EXPECTED_EXEC" "$DESKTOP_FILE"; then

    echo "[ERROR] Desktop entry belongs to another installation."

    echo "No changes have been made."

    exit 1

fi


# Section 5: User confirmation

echo ""
echo "This will remove NetSentry AI from the application menu."
echo ""
echo "Your source code, captures, database and reports"
echo "will remain preserved."
echo ""

read -r -p "Continue? [y/N]: " CONFIRMATION

case "$CONFIRMATION" in

    y|Y|yes|YES)
        echo "[INFO] Removing desktop registration..."
        ;;

    *)
        echo "[INFO] Uninstallation cancelled."
        exit 0
        ;;

esac


# Section 6: Remove desktop registration

rm -- "$DESKTOP_FILE"

echo "[OK] Desktop entry removed."


# Section 7: Refresh application database

if command -v update-desktop-database >/dev/null 2>&1; then

    update-desktop-database "$APPLICATION_DIRECTORY"

fi


# Section 8: Completion summary

echo ""
echo "=========================================="
echo "DESKTOP UNINSTALLATION COMPLETED"
echo "=========================================="

echo "[OK] Application registration removed."
echo "[OK] Source code preserved."
echo "[OK] Virtual environment preserved."
echo "[OK] User data preserved."
echo "[OK] System dependencies preserved."

echo ""
echo "To reinstall, execute:"
echo "$PROJECT_ROOT/scripts/install.sh"

echo "=========================================="
