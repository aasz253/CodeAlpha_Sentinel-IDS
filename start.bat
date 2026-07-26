@echo off
REM Sentinel IDS - Windows Startup Script

echo ===================================
echo    SENTINEL IDS - Starting...
echo ===================================

where python >nul 2>nul
if %errorlevel% neq 0 (
    echo Error: Python not found. Install Python 3.10+ from https://python.org
    exit /b 1
)

if not exist "venv" (
    echo Creating virtual environment...
    python -m venv venv
)

call venv\Scripts\activate.bat

echo Installing dependencies...
pip install -r requirements.txt -q

if not exist "logs" mkdir logs
if not exist "data" mkdir data
if not exist "instance" mkdir instance

echo Initializing database...
python -c "from app import create_app; create_app()"

echo.
echo ===================================
echo    SENTINEL IDS - Running
echo    http://localhost:5000
echo    Default: admin / admin123
echo ===================================
echo.

python run.py
