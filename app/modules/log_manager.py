"""
Sentinel IDS - Alert Log Manager
==================================

Orchestrates the full alert lifecycle:

1. Accept a raw parsed alert dict (from ``snort_parser``).
2. Deduplicate against existing records.
3. Persist to the ``alerts`` table.
4. Broadcast via Socket.IO to connected dashboard clients.
5. Dispatch email / Telegram notifications.
6. Load bulk log files.
7. Seed sample data for demos.

This module is the single write-path into the database -- all alert
creation flows through ``process_alert()``.
"""

import os
import logging
from datetime import datetime, timedelta
from typing import Callable

from app import db, socketio
from app.models import Alert
from app.modules.snort_parser import parse_snort_line
from app.modules.notifications import notify_all
from app.modules.mitre import map_to_mitre
from app.modules.geoip import lookup_ip

logger = logging.getLogger(__name__)

_alert_callback: Callable | None = None


def set_alert_callback(callback: Callable) -> None:
    """Register an optional callback invoked for every new alert."""
    global _alert_callback
    _alert_callback = callback


def process_alert(alert_data: dict) -> Alert | None:
    """
    Persist a single alert and broadcast it.

    Deduplicates by matching ``sid + source_ip + timestamp``.
    Returns the created ``Alert`` object, or ``None`` if duplicate/error.
    """
    try:
        existing = Alert.query.filter_by(
            sid=alert_data.get("sid"),
            source_ip=alert_data.get("source_ip"),
            timestamp=alert_data.get("timestamp"),
        ).first()

        if existing:
            return None

        # MITRE ATT&CK enrichment
        mitre = map_to_mitre(
            alert_data.get("category"),
            alert_data.get("message"),
        )

        # GeoIP enrichment
        source_ip = alert_data.get("source_ip")
        geo = lookup_ip(source_ip) if source_ip else {}

        alert = Alert(
            timestamp=alert_data.get("timestamp", datetime.utcnow()),
            sid=alert_data.get("sid", ""),
            severity=alert_data.get("severity", 0),
            severity_label=alert_data.get("severity_label", "info"),
            source_ip=source_ip,
            dest_ip=alert_data.get("dest_ip"),
            source_port=alert_data.get("source_port"),
            dest_port=alert_data.get("dest_port"),
            protocol=alert_data.get("protocol"),
            category=alert_data.get("category", "Other"),
            message=alert_data.get("message", ""),
            raw_log=alert_data.get("raw_log", ""),
            action=alert_data.get("action", "alert"),
            mitre_technique_id=mitre.get("technique_id"),
            mitre_technique_name=mitre.get("technique_name"),
            mitre_tactic=mitre.get("tactic"),
            source_country=geo.get("country"),
            source_country_code=geo.get("country_code"),
            source_city=geo.get("city"),
            source_latitude=geo.get("latitude"),
            source_longitude=geo.get("longitude"),
            source_isp=geo.get("isp"),
        )
        db.session.add(alert)
        db.session.commit()

        alert_dict = alert.to_dict()
        socketio.emit("new_alert", alert_dict, namespace="/")

        try:
            notify_all(alert_dict)
        except Exception as exc:
            logger.error("Notification dispatch error: %s", exc)

        if _alert_callback:
            try:
                _alert_callback(alert_dict)
            except Exception as exc:
                logger.error("Alert callback error: %s", exc)

        logger.info(
            "Alert #%d: SID=%s sev=%s src=%s dst=%s [%s]",
            alert.id, alert.sid, alert.severity_label,
            alert.source_ip, alert.dest_ip, alert.category,
        )
        return alert

    except Exception as exc:
        db.session.rollback()
        logger.error("Failed to process alert: %s", exc)
        return None


def load_log_file(log_path: str) -> int:
    """Bulk-load an existing Snort log file. Returns new alert count."""
    if not os.path.exists(log_path):
        logger.warning("Log file not found: %s", log_path)
        return 0

    count = 0
    try:
        with open(log_path, "r") as fh:
            for line in fh:
                parsed = parse_snort_line(line)
                if parsed and process_alert(parsed):
                    count += 1
        logger.info("Loaded %d alerts from %s", count, log_path)
    except Exception as exc:
        logger.error("Error loading log file: %s", exc)

    return count


# ---------------------------------------------------------------------------
# Demo / seed data for portfolio showcase
# ---------------------------------------------------------------------------

_SAMPLE_ALERTS: list[dict] = [
    {
        "sid": "1:18932:5", "severity": 4, "severity_label": "critical",
        "source_ip": "45.33.32.156", "dest_ip": "10.0.0.10",
        "source_port": 37215, "dest_port": 23, "protocol": "TCP",
        "category": "Exploit",
        "message": "ET EXPLOIT Huawei Router HG532 Remote Code Execution CVE-2017-17215",
        "raw_log": "[**] [1:18932:5] ET EXPLOIT Huawei Router Remote Code Execution [**]",
        "action": "drop",
        "offset_minutes": 18,
    },
    {
        "sid": "1:2024217:3", "severity": 3, "severity_label": "high",
        "source_ip": "192.168.1.105", "dest_ip": "10.0.0.50",
        "source_port": 4444, "dest_port": 80, "protocol": "TCP",
        "category": "Exploit",
        "message": "ET EXPLOIT Metasploit Payload Reverse HTTP",
        "raw_log": "[**] [1:2024217:3] ET EXPLOIT Metasploit Payload Reverse HTTP [**]",
        "action": "alert",
        "offset_minutes": 5,
    },
    {
        "sid": "1:2009582:4", "severity": 3, "severity_label": "high",
        "source_ip": "203.0.113.42", "dest_ip": "10.0.0.25",
        "source_port": 0, "dest_port": 0, "protocol": "ICMP",
        "category": "ICMP",
        "message": "ICMP PING NMAP",
        "raw_log": "[**] [1:2009582:4] ICMP PING NMAP [**]",
        "action": "alert",
        "offset_minutes": 12,
    },
    {
        "sid": "1:2025481:1", "severity": 3, "severity_label": "high",
        "source_ip": "45.77.65.211", "dest_ip": "10.0.0.10",
        "source_port": 6667, "dest_port": 49524, "protocol": "TCP",
        "category": "Backdoor",
        "message": "ET MALWARE Win32/Emotet CnC Checkin",
        "raw_log": "[**] [1:2025481:1] ET MALWARE Win32/Emotet CnC Checkin [**]",
        "action": "alert",
        "offset_minutes": 75,
    },
    {
        "sid": "1:2018959:4", "severity": 3, "severity_label": "high",
        "source_ip": "104.16.0.1", "dest_ip": "10.0.0.50",
        "source_port": 54321, "dest_port": 443, "protocol": "TCP",
        "category": "Malware",
        "message": "ET MALWARE Possible Zeus/Cridex SSL Contact",
        "raw_log": "[**] [1:2018959:4] ET MALWARE Possible Zeus/Cridex SSL Contact [**]",
        "action": "alert",
        "offset_minutes": 30,
    },
    {
        "sid": "1:2016413:3", "severity": 2, "severity_label": "medium",
        "source_ip": "198.51.100.73", "dest_ip": "10.0.0.100",
        "source_port": 0, "dest_port": 0, "protocol": "TCP",
        "category": "Port Scan",
        "message": "SCAN NMAP -sS",
        "raw_log": "[**] [1:2016413:3] SCAN NMAP -sS [**]",
        "action": "alert",
        "offset_minutes": 25,
    },
    {
        "sid": "1:2100498:7", "severity": 2, "severity_label": "medium",
        "source_ip": "172.16.0.200", "dest_ip": "10.0.0.10",
        "source_port": 49152, "dest_port": 8080, "protocol": "TCP",
        "category": "HTTP Attack",
        "message": "ET WEB_SERVER Possible SQL Injection Attempt",
        "raw_log": "[**] [1:2100498:7] ET WEB_SERVER Possible SQL Injection Attempt [**]",
        "action": "alert",
        "offset_minutes": 35,
    },
    {
        "sid": "1:2009582:4", "severity": 2, "severity_label": "medium",
        "source_ip": "10.0.0.55", "dest_ip": "192.168.2.100",
        "source_port": 1234, "dest_port": 22, "protocol": "TCP",
        "category": "Brute Force",
        "message": "ET SCAN Potential SSH Brute Force Attempt",
        "raw_log": "[**] [1:2009582:4] ET SCAN Potential SSH Brute Force Attempt [**]",
        "action": "alert",
        "offset_minutes": 48,
    },
    {
        "sid": "1:2013031:3", "severity": 2, "severity_label": "medium",
        "source_ip": "192.168.1.200", "dest_ip": "10.0.0.20",
        "source_port": 5555, "dest_port": 445, "protocol": "TCP",
        "category": "Exploit",
        "message": "ET EXPLOIT SMB-DS Rpc DsRolerUpgradeDownLevelServer",
        "raw_log": "[**] [1:2013031:3] ET EXPLOIT SMB-DS Rpc DsRolerUpgradeDownLevelServer [**]",
        "action": "alert",
        "offset_minutes": 55,
    },
    {
        "sid": "1:2013926:5", "severity": 2, "severity_label": "medium",
        "source_ip": "192.168.1.77", "dest_ip": "10.0.0.50",
        "source_port": 0, "dest_port": 80, "protocol": "TCP",
        "category": "HTTP Attack",
        "message": "ET WEB_SERVER PHP phpinfo() Information Disclosure Attempt",
        "raw_log": "[**] [1:2013926:5] ET WEB_SERVER PHP phpinfo() Information Disclosure [**]",
        "action": "alert",
        "offset_minutes": 90,
    },
    {
        "sid": "1:2001219:13", "severity": 1, "severity_label": "low",
        "source_ip": "192.168.1.5", "dest_ip": "8.8.8.8",
        "source_port": 5353, "dest_port": 53, "protocol": "UDP",
        "category": "DNS",
        "message": "INDICATOR-DNS query to *.bit domain",
        "raw_log": "[**] [1:2001219:13] INDICATOR-DNS query to *.bit domain [**]",
        "action": "alert",
        "offset_minutes": 42,
    },
    {
        "sid": "1:2020667:2", "severity": 1, "severity_label": "low",
        "source_ip": "10.0.0.1", "dest_ip": "192.168.1.1",
        "source_port": 0, "dest_port": 0, "protocol": "ICMP",
        "category": "ICMP",
        "message": "INDICATOR-ICMP Large ICMP Packet",
        "raw_log": "[**] [1:2020667:2] INDICATOR-ICMP Large ICMP Packet [**]",
        "action": "alert",
        "offset_minutes": 60,
    },
]


def generate_sample_alerts() -> int:
    """
    Seed the database with realistic demo alerts.

    Called once at startup so the dashboard is immediately populated
    with data for portfolio showcases and demos.

    Timestamps are generated relative to the current UTC time so the
    dashboard always shows recent, realistic-looking data.

    Returns:
        Number of alerts successfully created.
    """
    from app.models import utcnow

    count = 0
    now = utcnow()
    for template in _SAMPLE_ALERTS:
        data = {k: v for k, v in template.items() if k != "offset_minutes"}
        data["timestamp"] = now - timedelta(minutes=template.get("offset_minutes", 0))
        if process_alert(data):
            count += 1
    logger.info("Seeded %d sample alerts", count)
    return count
