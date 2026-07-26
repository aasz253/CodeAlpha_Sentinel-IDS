#!/usr/bin/env bash
# Sentinel IDS - Linux / macOS Startup Script
set -euo pipefail

echo "==================================="
echo "   SENTINEL IDS - Starting..."
echo "==================================="

# Detect python command
PYTHON_CMD=""
if command -v python3 &>/dev/null; then
    PYTHON_CMD="python3"
elif command -v python &>/dev/null; then
    PYTHON_CMD="python"
else
    echo "Error: Python not found. Install Python 3.10+ first."
    echo "  Ubuntu/Debian: sudo apt install python3 python3-venv python3-pip"
    echo "  macOS:         brew install python3"
    echo "  Windows:       Use start.bat instead"
    exit 1
fi

echo "Using: $($PYTHON_CMD --version)"

# Create virtual environment
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    $PYTHON_CMD -m venv venv
fi

# Activate
# shellcheck disable=SC1091
source venv/bin/activate

# Install dependencies
echo "Installing dependencies..."
pip install -r requirements.txt -q

# Create directories
mkdir -p logs data instance

# Initialize the app
echo "Initializing database..."
python -c "from app import create_app; create_app()"

echo ""
echo "==================================="
echo "   SENTINEL IDS - Running"
echo "   http://localhost:5000"
echo "   Default: admin / admin123"
echo "==================================="
echo ""

python run.py
