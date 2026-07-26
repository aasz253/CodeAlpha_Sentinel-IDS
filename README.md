# Sentinel IDS

**Professional Web-Based Network Intrusion Detection System**

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0-green?logo=flask&logoColor=white)
![Snort](https://img.shields.io/badge/Snort-IDS-orange)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Status](https://img.shields.io/badge/Status-Complete-brightgreen)

> A production-ready security dashboard that integrates with Snort IDS to provide real-time network threat monitoring, attack classification, and alert management through a modern web interface.

---

## Architecture

```
  Network Traffic
        |
     Snort IDS          Detection engine (signature-based)
        |
  Alert Log File        /var/log/snort/alert.log
        |
  Python Log Parser     Regex-based multi-format parser
        |
  SQLite Database       Structured alert storage
        |
  Flask REST API        11+ RESTful endpoints
        |
  Web Dashboard         Chart.js + Bootstrap 5 dark UI
        |
  +------------------+------------------+
  |                  |                  |
Charts & Graphs   Live Alerts    Notifications
                                    |       |
                                 Email    Telegram
```

## Features

| Feature | Description |
|---------|-------------|
| **Snort Integration** | Parses multiple Snort log formats (fast, full, syslog, ISO) |
| **Real-time Dashboard** | 24h trend, severity doughnut, category bars, attacker ranking |
| **Live Alerts** | WebSocket-pushed alerts with auto-refresh |
| **Attack Timeline** | Chronological dual-column timeline view |
| **Top Attackers** | Ranked attacker IPs with threat levels |
| **Search & Filter** | Full-text search across all alert fields |
| **Severity Classification** | Auto-classifies Critical / High / Medium / Low / Info |
| **Category Detection** | 14 attack categories (SQLi, XSS, DDoS, Malware, etc.) |
| **Email Alerts** | HTML email notifications via SMTP |
| **Telegram Alerts** | Bot notifications with Markdown formatting |
| **Authentication** | Role-based access (admin / analyst / viewer) |
| **Dark Theme** | Modern dark UI with light mode toggle |
| **Responsive** | Mobile-friendly layout |
| **CSV Export** | Export logs for offline analysis |
| **Health Check** | `/health` endpoint for monitoring |
| **Docker Support** | Dockerfile + docker-compose ready |
| **Test Suite** | Pytest tests for parser, models, and API |

## Quick Start

### Prerequisites

- **Python 3.10+** (3.11 or 3.12 recommended)
- **pip** (included with Python)
- **Git**
- (Optional) **Snort 2.9+** installed on the host for live traffic monitoring

---

### Linux (Ubuntu / Debian)

```bash
# Install system dependencies
sudo apt update
sudo apt install python3 python3-venv python3-pip git

# Clone the repository
git clone https://github.com/your-username/sentinel-ids.git
cd sentinel-ids

# Make the startup script executable and run
chmod +x start.sh
./start.sh
```

### Linux (Fedora / RHEL)

```bash
# Install system dependencies
sudo dnf install python3 python3-virtualenv git

# Clone and run
git clone https://github.com/your-username/sentinel-ids.git
cd sentinel-ids
chmod +x start.sh
./start.sh
```

### macOS

```bash
# Install Python (if not already installed)
brew install python3

# Clone and run
git clone https://github.com/your-username/sentinel-ids.git
cd sentinel-ids
chmod +x start.sh
./start.sh
```

### Windows

```cmd
REM Clone the repository
git clone https://github.com/your-username/sentinel-ids.git
cd sentinel-ids

REM Run the Windows startup script
start.bat
```

### Windows (PowerShell)

```powershell
# Clone the repository
git clone https://github.com/your-username/sentinel-ids.git
cd sentinel-ids

# Create virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Create directories
mkdir -p logs, data, instance

# Run
python run.py
```

### Docker

```bash
# Clone and start with Docker Compose
git clone https://github.com/your-username/sentinel-ids.git
cd sentinel-ids
docker-compose up -d

# View logs
docker-compose logs -f
```

### Manual Setup (Any OS)

```bash
# 1. Clone
git clone https://github.com/your-username/sentinel-ids.git
cd sentinel-ids

# 2. Create virtual environment
python3 -m venv venv

# 3. Activate virtual environment
#    Linux/macOS:
source venv/bin/activate
#    Windows CMD:
venv\Scripts\activate.bat
#    Windows PowerShell:
venv\Scripts\Activate.ps1

# 4. Install dependencies
pip install -r requirements.txt

# 5. Create required directories
mkdir -p logs data instance

# 6. (Optional) Configure environment
cp .env.example .env
# Edit .env with your SMTP and Telegram credentials

# 7. Run the application
python run.py
```

### Access the Dashboard

Open your browser and navigate to:

```
http://localhost:5000
```

**Default credentials:**
- Username: `admin`
- Password: `admin123`

> Change the default password immediately in production!

---

## Production Deployment

### With Gunicorn (Linux / macOS)

```bash
# Install gunicorn
pip install gunicorn

# Run with the included config
gunicorn -c gunicorn.conf.py run:app

# Or with systemd service
sudo cp scripts/sentinel-ids.service /etc/systemd/system/
sudo systemctl enable sentinel-ids
sudo systemctl start sentinel-ids
```

### Environment Variables

Copy `.env.example` to `.env` and configure:

| Variable | Default | Description |
|----------|---------|-------------|
| `SECRET_KEY` | dev-secret | Flask secret key (change in production) |
| `DATABASE_URL` | sqlite:///sentinel.db | Database connection string |
| `SNOORT_LOG_PATH` | /var/log/snort/alert.log | Snort alert log path |
| `LOG_POLL_INTERVAL` | 5 | Seconds between log polls |
| `SMTP_SERVER` | smtp.gmail.com | Email SMTP server |
| `SMTP_PORT` | 587 | SMTP port |
| `SMTP_USERNAME` | (empty) | SMTP login email |
| `SMTP_PASSWORD` | (empty) | SMTP app password |
| `ALERT_EMAIL_RECIPIENT` | (empty) | Alert email recipient |
| `TELEGRAM_BOT_TOKEN` | (empty) | Telegram bot API token |
| `TELEGRAM_CHAT_ID` | (empty) | Telegram chat/group ID |
| `PORT` | 5000 | Server port |
| `LOG_LEVEL` | INFO | Logging level |

---

## Project Structure

```
sentinel-ids/
|
+-- app/                         # Flask application package
|   +-- __init__.py              # App factory, extension init, error handlers
|   +-- config.py                # Configuration classes (Dev/Prod/Test)
|   +-- models.py                # SQLAlchemy models (User, Alert, Settings)
|   |
|   +-- modules/                 # Business logic layer
|   |   +-- __init__.py
|   |   +-- snort_parser.py      # Multi-format Snort log parser
|   |   +-- log_manager.py       # Alert lifecycle orchestration
|   |   +-- notifications.py     # Email & Telegram dispatch
|   |
|   +-- routes/                  # Flask blueprint routes
|   |   +-- __init__.py
|   |   +-- auth.py              # Login, logout, profile
|   |   +-- dashboard.py         # Page view routes
|   |   +-- api.py               # REST API (11 endpoints)
|   |   +-- logs.py              # Log viewer page
|   |   +-- settings.py          # Settings page
|   |
|   +-- templates/               # Jinja2 HTML templates
|   |   +-- base.html            # Base layout with sidebar
|   |   +-- login.html           # Authentication page
|   |   +-- dashboard.html       # Main dashboard with charts
|   |   +-- alerts.html          # Live alerts table
|   |   +-- timeline.html        # Attack timeline view
|   |   +-- top_attackers.html   # Attacker IP ranking
|   |   +-- logs.html            # Searchable log viewer
|   |   +-- settings.html        # Configuration page
|   |   +-- profile.html         # User profile page
|   |
|   +-- static/                  # Frontend assets
|       +-- css/style.css        # Custom dark theme CSS
|       +-- js/main.js           # Socket.IO, theme toggle, utilities
|
+-- snort/                       # Snort IDS configuration
|   +-- snort.conf               # Main Snort config file
|   +-- classification.config    # Alert classification taxonomy
|   +-- reference.config         # Reference URLs
|   +-- rules/
|       +-- local.rules          # Custom detection rules
|
+-- tests/                       # Test suite
|   +-- __init__.py
|   +-- test_sentinel.py         # Parser, model, and API tests
|
+-- run.py                       # Application entry point
+-- gunicorn.conf.py             # Production WSGI config
+-- requirements.txt             # Python dependencies
+-- start.sh                     # Linux/macOS startup script
+-- start.bat                    # Windows startup script
+-- Dockerfile                   # Container build file
+-- docker-compose.yml           # Multi-container orchestration
+-- .env.example                 # Environment variable template
+-- .gitignore                   # Git ignore rules
+-- LICENSE                      # MIT License
+-- CONTRIBUTING.md              # Contribution guidelines
+-- README.md                    # This file
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Health check (no auth required) |
| `GET` | `/api/stats` | Dashboard statistics |
| `GET` | `/api/alerts` | Paginated alert list with filters |
| `GET` | `/api/alerts/<id>` | Single alert detail |
| `POST` | `/api/alerts/<id>/acknowledge` | Acknowledge one alert |
| `POST` | `/api/alerts/acknowledge-all` | Acknowledge all alerts |
| `DELETE` | `/api/alerts/<id>` | Delete an alert |
| `GET` | `/api/attackers` | Top attacker IPs |
| `GET` | `/api/timeline` | Timeline data |
| `GET` | `/api/categories` | Category breakdown |
| `GET` | `/api/severity-distribution` | Severity counts |
| `GET` | `/api/daily-trend` | Daily alert trend |

### Filter Parameters for `/api/alerts`

| Parameter | Type | Description |
|-----------|------|-------------|
| `page` | int | Page number (default 1) |
| `per_page` | int | Results per page (default 50, max 200) |
| `severity` | string | Filter: critical, high, medium, low, info |
| `category` | string | Filter by attack category |
| `source_ip` | string | Filter by source IP address |
| `search` | string | Full-text search |
| `start_date` | ISO-8601 | Start date filter |
| `end_date` | ISO-8601 | End date filter |

## Running Tests

```bash
# Install test dependencies
pip install pytest

# Run all tests
python -m pytest tests/ -v

# Run with coverage
pip install pytest-cov
python -m pytest tests/ --cov=app --cov-report=term-missing
```

## Tech Stack

| Layer | Technology |
|-------|------------|
| IDS Engine | Snort 2.9+ |
| Backend | Python 3.10+, Flask 3.0 |
| ORM | SQLAlchemy 2.0 |
| Database | SQLite (portable, zero-config) |
| Real-time | Flask-SocketIO (WebSocket) |
| Auth | Flask-Login |
| Frontend | Bootstrap 5, Chart.js 4 |
| Notifications | SMTP Email, Telegram Bot API |
| Production Server | Gunicorn |
| Scheduler | APScheduler |
| Containers | Docker, Docker Compose |

## Custom Snort Rules

The project includes 13 custom detection rules in `snort/rules/local.rules`:

| SID | Description |
|-----|-------------|
| 1000001 | Nmap SYN scan detection |
| 1000002 | Nmap ICMP ping scan |
| 1000003 | SSH brute force |
| 1000004 | FTP brute force |
| 1000005-6 | SQL injection attempts |
| 1000007 | XSS script tag detection |
| 1000008 | SMB exploitation |
| 1000009 | Telnet brute force |
| 1000010 | DNS tunneling |
| 1000011-12 | Reverse shell detection |
| 1000013 | C2 beacon detection |

---

## Author

**Developed by Sifuna Codex** as part of the **CodeAlpha Cyber Security Internship Program**.

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
