"""
Sentinel IDS - Database Models
================================

SQLAlchemy ORM models for the application.  Three tables are defined:

* **User**  -- authenticated dashboard users with role-based access.
* **Alert** -- parsed Snort intrusion detection alerts.
* **Settings** -- key/value store for runtime configuration.
"""

from datetime import datetime, timezone
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import UserMixin
from app import db, login_manager


def utcnow():
    """Return the current UTC time as a timezone-aware datetime."""
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    """
    Dashboard user account.

    Attributes:
        username: Unique login name.
        password_hash: Werkzeug-hashed password (never store plaintext).
        role: One of ``admin``, ``analyst``, ``viewer``.
        email / telegram_chat_id: Optional notification destinations.
        email_alerts / telegram_alerts: Toggle per-channel notifications.
    """

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="viewer")
    email = db.Column(db.String(120), nullable=True)
    telegram_chat_id = db.Column(db.String(50), nullable=True)
    email_alerts = db.Column(db.Boolean, default=False)
    telegram_alerts = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=utcnow)

    def set_password(self, password: str) -> None:
        """Hash and store *password*."""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        """Return ``True`` if *password* matches the stored hash."""
        return check_password_hash(self.password_hash, password)

    def to_dict(self) -> dict:
        """Serialize safe fields for API responses (never expose hash)."""
        return {
            "id": self.id,
            "username": self.username,
            "role": self.role,
            "email": self.email,
            "email_alerts": self.email_alerts,
            "telegram_alerts": self.telegram_alerts,
            "created_at": _to_utc_iso(self.created_at),
        }


class Alert(db.Model):
    """
    A single intrusion detection alert parsed from Snort output.

    Indexed columns: ``timestamp``, ``severity``, ``source_ip``,
    ``dest_ip``, ``category`` -- chosen for the most frequent query
    patterns (time-range scans, top-attacker ranking, category
    aggregation).
    """

    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=utcnow, index=True)
    sid = db.Column(db.String(20), nullable=True, index=True)
    severity = db.Column(db.Integer, default=0, index=True)
    severity_label = db.Column(db.String(20), default="info")
    source_ip = db.Column(db.String(45), index=True)
    dest_ip = db.Column(db.String(45), index=True)
    source_port = db.Column(db.Integer, nullable=True)
    dest_port = db.Column(db.Integer, nullable=True)
    protocol = db.Column(db.String(10), nullable=True)
    category = db.Column(db.String(100), nullable=True, index=True)
    message = db.Column(db.Text, nullable=True)
    raw_log = db.Column(db.Text, nullable=True)
    action = db.Column(db.String(20), default="alert")
    acknowledged = db.Column(db.Boolean, default=False, index=False)
    blocked = db.Column(db.Boolean, default=False)

    # MITRE ATT&CK enrichment
    mitre_technique_id = db.Column(db.String(20), nullable=True)
    mitre_technique_name = db.Column(db.String(100), nullable=True)
    mitre_tactic = db.Column(db.String(50), nullable=True)

    # GeoIP enrichment
    source_country = db.Column(db.String(100), nullable=True)
    source_country_code = db.Column(db.String(5), nullable=True)
    source_city = db.Column(db.String(100), nullable=True)
    source_latitude = db.Column(db.Float, nullable=True)
    source_longitude = db.Column(db.Float, nullable=True)
    source_isp = db.Column(db.String(200), nullable=True)

    def to_dict(self) -> dict:
        """Serialize to a dictionary suitable for JSON responses.

        Timestamps are always emitted as ISO-8601 with a ``Z`` suffix
        so that JavaScript correctly interprets them as UTC and
        ``toLocaleTimeString()`` converts to the user's local zone.
        """
        return {
            "id": self.id,
            "timestamp": _to_utc_iso(self.timestamp),
            "sid": self.sid,
            "severity": self.severity,
            "severity_label": self.severity_label,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "source_port": self.source_port,
            "dest_port": self.dest_port,
            "protocol": self.protocol,
            "category": self.category,
            "message": self.message,
            "raw_log": self.raw_log,
            "action": self.action,
            "acknowledged": self.acknowledged,
            "blocked": self.blocked,
            "mitre_technique_id": self.mitre_technique_id,
            "mitre_technique_name": self.mitre_technique_name,
            "mitre_tactic": self.mitre_tactic,
            "source_country": self.source_country,
            "source_country_code": self.source_country_code,
            "source_city": self.source_city,
            "source_latitude": self.source_latitude,
            "source_longitude": self.source_longitude,
            "source_isp": self.source_isp,
        }


class Settings(db.Model):
    """Generic key/value settings store."""

    __tablename__ = "settings"

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(100), unique=True, nullable=False)
    value = db.Column(db.Text, nullable=True)
    updated_at = db.Column(
        db.DateTime,
        default=utcnow,
        onupdate=utcnow,
    )


def _to_utc_iso(dt) -> str | None:
    """Convert a datetime to an ISO-8601 string ending with ``Z``.

    Handles both timezone-aware and naive datetimes.  Naive datetimes
    are assumed to already be in UTC (legacy data).
    """
    if dt is None:
        return None
    if dt.tzinfo is None:
        # Assume naive == UTC (backward compat with old rows)
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@login_manager.user_loader
def load_user(user_id: str) -> User | None:
    """Flask-Login callback -- load a user by primary key."""
    return db.session.get(User, int(user_id))
