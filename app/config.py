"""
Sentinel IDS - Configuration
==============================

Central configuration class. All secrets and tunables are read from
environment variables with sensible defaults for local development.

Set a ``.env`` file or export variables before running.  See
``.env.example`` for the full list.
"""

import os
from pathlib import Path


class Config:
    """Base configuration shared across all environments."""

    # --- Flask ---
    SECRET_KEY: str = os.environ.get(
        "SECRET_KEY", "sentinel-ids-dev-secret-change-in-production"
    )
    SQLALCHEMY_DATABASE_URI: str = os.environ.get(
        "DATABASE_URL", "sqlite:///sentinel.db"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS: bool = False

    # --- Snort Integration ---
    SNOORT_LOG_PATH: str = os.environ.get(
        "SNOORT_LOG_PATH", "/var/log/snort/alert_fast.txt"
    )
    LOG_POLL_INTERVAL: int = int(os.environ.get("LOG_POLL_INTERVAL", "5"))

    # --- Email (SMTP) Alerts ---
    SMTP_SERVER: str = os.environ.get("SMTP_SERVER", "smtp.gmail.com")
    SMTP_PORT: int = int(os.environ.get("SMTP_PORT", "587"))
    SMTP_USERNAME: str = os.environ.get("SMTP_USERNAME", "")
    SMTP_PASSWORD: str = os.environ.get("SMTP_PASSWORD", "")
    ALERT_EMAIL_RECIPIENT: str = os.environ.get("ALERT_EMAIL_RECIPIENT", "")

    # --- Telegram Alerts ---
    TELEGRAM_BOT_TOKEN: str = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    TELEGRAM_CHAT_ID: str = os.environ.get("TELEGRAM_CHAT_ID", "")

    # --- Severity Classification ---
    SEVERITY_LEVELS: dict[str, int] = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
        "info": 0,
    }

    # --- Pagination ---
    ALERTS_PER_PAGE: int = int(os.environ.get("ALERTS_PER_PAGE", "50"))
    MAX_ALERTS_PER_PAGE: int = int(os.environ.get("MAX_ALERTS_PER_PAGE", "200"))

    # --- Project Paths ---
    BASE_DIR: Path = Path(__file__).resolve().parent.parent


class DevelopmentConfig(Config):
    """Development overrides."""
    DEBUG: bool = True


class ProductionConfig(Config):
    """Production overrides."""
    DEBUG: bool = False
    SQLALCHEMY_DATABASE_URI: str = os.environ.get(
        "DATABASE_URL", "sqlite:///instance/sentinel.db"
    )


class TestingConfig(Config):
    """Testing overrides."""
    TESTING: bool = True
    SQLALCHEMY_DATABASE_URI: str = "sqlite:///:memory:"
