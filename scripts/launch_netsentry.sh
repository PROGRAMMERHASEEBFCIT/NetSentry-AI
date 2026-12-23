#!/usr/bin/env bash

# ==========================================
# NetSentry AI - Application Launcher
# ==========================================

set -u

umask 077


# Section 1: Locate application directory

SCRIPT_DIRECTORY="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

PROJECT_ROOT="$(cd -- "$SCRIPT_DIRECTORY/.." && pwd)"

PYTHON="$PROJECT_ROOT/venv/bin/python"

LOG_DIRECTORY="$PROJECT_ROOT/logs"

LAUNCHER_LOG="$LOG_DIRECTORY/launcher.log"

export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"


# Section 2: Display startup errors

show_error() {

    echo "ERROR: $1" >&2

    if command -v zenity >/dev/null 2>&1; then

        zenity --error \
            --title="NetSentry AI" \
            --text="$1"

    fi
}


# Section 3: Prevent root execution

if [ "$(id -u)" -eq 0 ]; then

    show_error "Do not launch NetSentry AI as root."

    exit 1

fi


# Section 4: Initialize logging

mkdir -p "$LOG_DIRECTORY" || exit 1

touch "$LAUNCHER_LOG" || exit 1

chmod 600 "$LAUNCHER_LOG"

exec > >(tee -a "$LAUNCHER_LOG") 2>&1

echo ""
echo "=========================================="
echo "NetSentry AI - Application Launcher"
echo "Started: $(date)"
echo "=========================================="


# Section 5: Validate Python environment

if [ ! -x "$PYTHON" ]; then

    show_error "Python environment is missing. Complete application installation first."

    exit 1

fi

echo "[OK] Python environment located."


# Section 6: Validate system dependencies

for dependency in tshark dumpcap ip; do

    if ! command -v "$dependency" >/dev/null 2>&1; then

        show_error "Required dependency missing: $dependency"

        exit 1

    fi

    echo "[OK] $dependency available."

done


# Section 7: Set application working directory

cd "$PROJECT_ROOT" || exit 1

echo "[OK] Application directory located."


# Section 8: Prevent duplicate application instances

exec 9>"$LOG_DIRECTORY/application.lock"

if ! flock -n 9; then

    show_error "NetSentry AI is already running."

    exit 1

fi


# Section 9: Initialize local AI service

echo "[INFO] Checking local AI environment..."

if "$PYTHON" -m ai_engine.ai_service_manager 9>&-; then

    echo "[OK] Local AI environment ready."

else

    echo "[WARNING] Local AI unavailable."

    echo "[INFO] Continuing with limited AI functionality."

fi


# Section 10: Launch graphical interface

echo "[INFO] Launching NetSentry AI..."

"$PYTHON" -m frontend.app 9>&-

EXIT_CODE=$?


# Section 11: Application shutdown

echo "[INFO] Application closed."

echo "[INFO] Exit code: $EXIT_CODE"

echo "[INFO] Finished: $(date)"

echo "=========================================="

if [ "$EXIT_CODE" -ne 0 ]; then

    show_error "NetSentry AI exited unexpectedly. Check logs/launcher.log."

fi

exit "$EXIT_CODE"
