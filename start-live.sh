#!/usr/bin/env bash
# Sentinel IDS - Live Mode (Snort + Dashboard)
# Starts Snort capturing real network traffic, then launches the dashboard.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SNORT_CONFIG="$SCRIPT_DIR/snort/etc/sentinel.lua"
SNORT_LOG_DIR="/var/log/snort"
INTERFACE="${1:-wlan0}"

echo "==================================="
echo "   SENTINEL IDS - LIVE MODE"
echo "   Interface: $INTERFACE"
echo "==================================="

# Check Snort is installed
if ! command -v snort &>/dev/null; then
    echo "Error: Snort not found. Install with:"
    echo "  sudo apt update && sudo apt install snort -y"
    exit 1
fi

# Create log directory
sudo mkdir -p "$SNORT_LOG_DIR"
sudo chmod 777 "$SNORT_LOG_DIR"

# Kill any existing Snort instances
sudo pkill snort 2>/dev/null || true
sleep 1

# Start Snort in background
echo "[*] Starting Snort on $INTERFACE..."
sudo snort -c "$SNORT_CONFIG" -i "$INTERFACE" -l "$SNORT_LOG_DIR" -A fast -q &
SNORT_PID=$!
echo "[*] Snort PID: $SNORT_PID"

# Wait for alert file to be created
echo "[*] Waiting for alert log..."
for i in $(seq 1 30); do
    if [ -f "$SNORT_LOG_DIR/alert_fast.txt" ]; then
        echo "[*] Alert log ready at $SNORT_LOG_DIR/alert_fast.txt"
        sudo chmod 644 "$SNORT_LOG_DIR/alert_fast.txt"
        break
    fi
    sleep 1
done

if [ ! -f "$SNORT_LOG_DIR/alert_fast.txt" ]; then
    echo "[!] Warning: Alert file not yet created. Snort may need more time."
fi

# Detect python
PYTHON_CMD=""
if command -v python3 &>/dev/null; then
    PYTHON_CMD="python3"
elif command -v python &>/dev/null; then
    PYTHON_CMD="python"
else
    echo "Error: Python not found."
    exit 1
fi

# Activate venv if present
if [ -d "$SCRIPT_DIR/venv" ]; then
    source "$SCRIPT_DIR/venv/bin/activate"
fi

# Set Snort log path
export SNOORT_LOG_PATH="$SNORT_LOG_DIR/alert_fast.txt"

echo ""
echo "==================================="
echo "   SENTINEL IDS - Running"
echo "   http://localhost:5000"
echo "   Snort: monitoring $INTERFACE"
echo "   Default: admin / admin123"
echo "==================================="
echo ""
echo "Press Ctrl+C to stop both Snort and Sentinel"
echo ""

# Background: keep alert file readable
(sudo chmod 644 "$SNORT_LOG_DIR/alert_fast.txt" 2>/dev/null; while true; do sleep 10; sudo chmod 644 "$SNORT_LOG_DIR/alert_fast.txt" 2>/dev/null; done) &
CHMOD_PID=$!

# Trap Ctrl+C to kill Snort and chmod on exit
trap "echo ''; echo '[*] Stopping Snort...'; sudo kill $SNORT_PID 2>/dev/null; sudo kill $CHMOD_PID 2>/dev/null; echo '[*] Done.'; exit 0" INT TERM

$PYTHON_CMD "$SCRIPT_DIR/run.py"
