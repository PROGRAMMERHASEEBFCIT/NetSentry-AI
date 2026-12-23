#!/usr/bin/env bash

# NetSentry AI - System Compatibility Checker

set -u

REQUIRED_FAILURES=0
WARNINGS=0

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"


# Section 1: Result functions

pass() {
    echo "[PASS] $1"
}

fail() {
    echo "[FAIL] $1"
    REQUIRED_FAILURES=$((REQUIRED_FAILURES + 1))
}

warn() {
    echo "[WARN] $1"
    WARNINGS=$((WARNINGS + 1))
}


echo "=========================================="
echo "NetSentry AI - System Compatibility"
echo "=========================================="


# Section 2: Operating system

echo ""
echo "===== OPERATING SYSTEM ====="

if [ "$(uname -s)" = "Linux" ]; then
    pass "Linux operating system detected."
else
    fail "Linux operating system required."
fi

if [ -f /etc/os-release ]; then
    grep '^PRETTY_NAME=' /etc/os-release
fi

echo "Architecture: $(uname -m)"


# Section 3: Hardware information

echo ""
echo "===== HARDWARE INFORMATION ====="

echo "CPU threads: $(nproc)"

free -h

echo ""
echo "Available disk space:"

df -h "$PROJECT_ROOT"


# Section 4: Required system dependencies

echo ""
echo "===== REQUIRED DEPENDENCIES ====="

for dependency in tshark dumpcap ip flock; do

    if command -v "$dependency" >/dev/null 2>&1; then

        pass "$dependency: $(command -v "$dependency")"

    else

        fail "$dependency is missing."

    fi

done


# Section 5: Python environment

echo ""
echo "===== PYTHON ENVIRONMENT ====="

PYTHON="$PROJECT_ROOT/venv/bin/python"

if [ -x "$PYTHON" ]; then

    pass "Project virtual environment available."

    "$PYTHON" --version

    if "$PYTHON" -m pip check; then
        pass "Python dependency consistency."
    else
        fail "Python dependency conflicts detected."
    fi

    if "$PYTHON" -c \
        "import PySide6, pyqtgraph, numpy, reportlab, sqlite3"; then

        pass "Core Python libraries imported successfully."

    else

        fail "Required Python libraries unavailable."

    fi

else

    fail "Project virtual environment missing."

fi


# Section 6: Capture permissions

echo ""
echo "===== NETWORK CAPTURE ====="

if command -v dumpcap >/dev/null 2>&1; then

    if timeout 10 dumpcap -D >/dev/null 2>&1; then

        pass "Capture interface enumeration successful."

    else

        fail "Unable to enumerate capture interfaces."

    fi

    if command -v getcap >/dev/null 2>&1; then

        getcap "$(command -v dumpcap)"

    fi

fi

echo "User groups: $(id -nG)"


# Section 7: Optional AI dependencies

echo ""
echo "===== LOCAL AI ENVIRONMENT ====="

if command -v ollama >/dev/null 2>&1; then

    pass "Ollama installation detected."

    if [ -x "$PYTHON" ]; then

        if (
            cd "$PROJECT_ROOT" &&
            "$PYTHON" -c \
            "from ai_engine.ai_service_manager import is_model_available; raise SystemExit(0 if is_model_available() else 1)"
        ); then

            pass "Local AI server and required model available."

        else

            warn "AI server offline or required model unavailable."

        fi

    fi

else

    warn "Ollama missing. Local generative AI unavailable."

fi


# Section 8: Desktop integration

echo ""
echo "===== DESKTOP INTEGRATION ====="

DESKTOP_FILE="$HOME/.local/share/applications/netsentry-ai.desktop"

if [ -f "$DESKTOP_FILE" ]; then

    pass "NetSentry AI desktop entry installed."

else

    warn "Desktop entry not installed."

fi

if command -v desktop-file-validate >/dev/null 2>&1; then

    pass "Desktop validation utility available."

else

    warn "Desktop validation utility missing."

fi

if command -v zenity >/dev/null 2>&1; then

    pass "Graphical error dialog utility available."

else

    warn "Zenity unavailable."

fi


# Section 9: Final compatibility report

echo ""
echo "=========================================="
echo "SYSTEM COMPATIBILITY SUMMARY"
echo "=========================================="

echo "Required failures: $REQUIRED_FAILURES"
echo "Warnings: $WARNINGS"

if [ "$REQUIRED_FAILURES" -eq 0 ]; then

    echo "RESULT: SYSTEM CHECKS PASSED"

    exit 0

else

    echo "RESULT: CONFIGURATION REQUIRED"

    exit 1

fi
