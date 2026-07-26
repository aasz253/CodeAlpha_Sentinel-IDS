"""
Sentinel IDS - Test Suite
===========================

Tests for the Snort log parser, alert classification, API endpoints,
and database models.

Run with::

    python -m pytest tests/ -v
"""

import pytest
from datetime import datetime, timedelta

from app import create_app, db
from app.models import User, Alert
from app.modules.snort_parser import (
    parse_snort_line,
    classify_severity,
    classify_category,
    extract_ips_ports,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def app():
    """Create a test application with an in-memory database."""
    application = create_app("app.config.TestingConfig")
    with application.app_context():
        db.create_all()
        yield application
        db.drop_all()


@pytest.fixture
def client(app):
    """Flask test client."""
    return app.test_client()


@pytest.fixture
def logged_in_client(client, app):
    """Test client with an authenticated admin session."""
    with app.app_context():
        admin = User(username="testadmin", role="admin")
        admin.set_password("testpass")
        db.session.add(admin)
        db.session.commit()

    client.post("/login", data={"username": "testadmin", "password": "testpass"})
    return client


# ---------------------------------------------------------------------------
# Parser tests
# ---------------------------------------------------------------------------

class TestParseSnortLine:
    """Tests for ``parse_snort_line()``."""

    def test_bare_alert(self):
        line = '[**] [1:2024217:3] ET EXPLOIT Metasploit Payload [**]'
        result = parse_snort_line(line)
        assert result is not None
        assert result["sid"] == "1:2024217:3"
        assert "Metasploit" in result["message"]

    def test_comment_line_returns_none(self):
        assert parse_snort_line("# This is a comment") is None
        assert parse_snort_line("-- Snort init --") is None

    def test_blank_line_returns_none(self):
        assert parse_snort_line("") is None
        assert parse_snort_line("   ") is None

    def test_severity_keyword_detection(self):
        line = '[**] [1:1001:1] SQL Injection detected [**]'
        result = parse_snort_line(line)
        assert result is not None
        assert result["severity_label"] == "high"

    def test_category_classification(self):
        line = '[**] [1:1002:1] XSS attack attempt [**]'
        result = parse_snort_line(line)
        assert result is not None
        assert result["category"] == "XSS"

    def test_returns_none_for_garbage(self):
        assert parse_snort_line("not a snort log at all") is None


class TestClassifySeverity:
    """Tests for ``classify_severity()``."""

    def test_explicit_critical(self):
        result = classify_severity("anything", "critical")
        assert result["level"] == 4
        assert result["label"] == "critical"

    def test_explicit_high(self):
        result = classify_severity("anything", "high")
        assert result["level"] == 3

    def test_keyword_rce(self):
        result = classify_severity("remote code execution via RCE payload")
        assert result["level"] == 4

    def test_keyword_exploit(self):
        result = classify_severity("ET EXPLOIT Metasploit")
        assert result["level"] == 3

    def test_keyword_scan(self):
        result = classify_severity("SCAN NMAP port scan")
        assert result["level"] == 2

    def test_info_fallback(self):
        result = classify_severity("normal traffic observed")
        assert result["label"] == "info"


class TestClassifyCategory:
    """Tests for ``classify_category()``."""

    def test_sql_injection(self):
        assert classify_category("SQL injection attempt") == "SQL Injection"

    def test_brute_force(self):
        assert classify_category("Brute force login attempt") == "Brute Force"

    def test_malware(self):
        assert classify_category("Malware detected in traffic") == "Malware"

    def test_ddos(self):
        assert classify_category("DDoS flood detected") == "DDoS"

    def test_unknown_returns_other(self):
        assert classify_category("random message") == "Other"


class TestExtractIpsPorts:
    """Tests for ``extract_ips_ports()``."""

    def test_arrow_pattern(self):
        src, dst, sp, dp = extract_ips_ports("192.168.1.1:80 -> 10.0.0.1:443")
        assert src == "192.168.1.1"
        assert dst == "10.0.0.1"
        assert sp == 80
        assert dp == 443

    def test_no_ports(self):
        src, dst, sp, dp = extract_ips_ports("192.168.1.1 -> 10.0.0.1")
        assert src == "192.168.1.1"
        assert dst == "10.0.0.1"
        assert sp is None
        assert dp is None

    def test_no_ips(self):
        src, dst, sp, dp = extract_ips_ports("no addresses here")
        assert src is None
        assert dst is None


# ---------------------------------------------------------------------------
# Model tests
# ---------------------------------------------------------------------------

class TestUserModel:
    """Tests for the User ORM model."""

    def test_set_and_check_password(self, app):
        with app.app_context():
            user = User(username="tester")
            user.set_password("secret123")
            assert user.check_password("secret123") is True
            assert user.check_password("wrong") is False

    def test_to_dict_excludes_hash(self, app):
        with app.app_context():
            user = User(username="tester")
            user.set_password("secret")
            d = user.to_dict()
            assert "password_hash" not in d
            assert d["username"] == "tester"


class TestAlertModel:
    """Tests for the Alert ORM model."""

    def test_to_dict(self, app):
        with app.app_context():
            alert = Alert(
                sid="1:100:1", severity=3, severity_label="high",
                source_ip="1.2.3.4", dest_ip="5.6.7.8",
                category="Exploit", message="test",
            )
            db.session.add(alert)
            db.session.commit()
            d = alert.to_dict()
            assert d["sid"] == "1:100:1"
            assert d["source_ip"] == "1.2.3.4"


# ---------------------------------------------------------------------------
# API tests
# ---------------------------------------------------------------------------

class TestHealthEndpoint:
    def test_health(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.get_json()["status"] == "ok"


class TestAuthRoutes:
    def test_login_page_loads(self, client):
        resp = client.get("/login")
        assert resp.status_code == 200

    def test_login_success(self, client, app):
        with app.app_context():
            if not User.query.filter_by(username="admin").first():
                admin = User(username="admin", role="admin")
                admin.set_password("admin123")
                db.session.add(admin)
                db.session.commit()

        resp = client.post("/login", data={
            "username": "admin", "password": "admin123"
        }, follow_redirects=False)
        assert resp.status_code in (302, 200)

    def test_login_failure(self, client, app):
        resp = client.post("/login", data={
            "username": "nobody", "password": "wrong"
        })
        assert resp.status_code == 200


class TestApiEndpoints:
    def test_stats_requires_auth(self, client):
        resp = client.get("/api/stats")
        assert resp.status_code in (302, 401)

    def test_stats_returns_json(self, logged_in_client):
        resp = logged_in_client.get("/api/stats")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "total_alerts" in data
        assert "severity" in data

    def test_alerts_list(self, logged_in_client):
        resp = logged_in_client.get("/api/alerts")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "alerts" in data
        assert "total" in data

    def test_categories(self, logged_in_client):
        resp = logged_in_client.get("/api/categories")
        assert resp.status_code == 200
        assert "categories" in resp.get_json()

    def test_attackers(self, logged_in_client):
        resp = logged_in_client.get("/api/attackers")
        assert resp.status_code == 200
        assert "attackers" in resp.get_json()
