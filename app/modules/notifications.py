"""
Sentinel IDS - Notification System
====================================

Dispatches alert notifications over email (SMTP) and Telegram.

Each sender function is self-contained, catches its own exceptions,
and returns a boolean indicating success.  ``notify_all()`` is the
single entry-point that fans out to all enabled channels for a user
(or every opted-in user when called without a specific target).

Configuration is pulled from Flask ``current_app.config``.  See
``.env.example`` for the required environment variables.
"""

import smtplib
import logging
import requests
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from flask import current_app

logger = logging.getLogger(__name__)

_SEVERITY_COLORS = {
    "critical": "#dc3545",
    "high":     "#fd7e14",
    "medium":   "#ffc107",
    "low":      "#28a745",
    "info":     "#17a2b8",
}

_SEVERITY_EMOJI = {
    "critical": "\U0001f534",
    "high":     "\U0001f7e0",
    "medium":   "\U0001f7e1",
    "low":      "\U0001f7e2",
    "info":     "\U0001f535",
}


def _build_email_html(alert: dict) -> str:
    """Return a styled HTML email body for the given alert dict."""
    color = _SEVERITY_COLORS.get(alert.get("severity_label", "info"), "#6c757d")
    sev = alert.get("severity_label", "Unknown").upper()

    rows = [
        ("SID",          alert.get("sid", "N/A")),
        ("Timestamp",    alert.get("timestamp", "N/A")),
        ("Source IP",    alert.get("source_ip", "Unknown")),
        ("Destination",  alert.get("dest_ip", "Unknown")),
        ("Category",     alert.get("category", "Other")),
        ("Message",      alert.get("message", "N/A")),
    ]

    table_rows = "\n".join(
        f'<tr style="border-bottom:1px solid #0f3460">'
        f'<td style="padding:10px;color:#888">{label}</td>'
        f'<td style="padding:10px">{value}</td></tr>'
        for label, value in rows
    )

    return f"""<!DOCTYPE html>
<html><body style="font-family:Arial,sans-serif;background:#1a1a2e;color:#e0e0e0">
<div style="max-width:600px;margin:0 auto;padding:20px;background:#16213e;
     border-radius:10px;border:1px solid #0f3460">
  <div style="text-align:center;padding:20px;background:{color};
       border-radius:8px;margin-bottom:20px">
    <h1 style="margin:0;color:#fff;font-size:24px">Sentinel IDS Alert</h1>
    <p style="margin:5px 0 0;color:#fff">Severity: {sev}</p>
  </div>
  <table style="width:100%;border-collapse:collapse;margin-bottom:20px">
    {table_rows}
  </table>
  <p style="text-align:center;color:#555;font-size:12px">
    Sentinel IDS &mdash; Network Intrusion Detection System
  </p>
</div></body></html>"""


def _build_telegram_text(alert: dict) -> str:
    """Return a Markdown-formatted Telegram message."""
    emoji = _SEVERITY_EMOJI.get(alert.get("severity_label", "info"), "\u26aa")
    sev = alert.get("severity_label", "Unknown").upper()
    return (
        f"*{emoji} Sentinel IDS Alert*\n\n"
        f"*Severity:* `{sev}`\n"
        f"*SID:* `{alert.get('sid', 'N/A')}`\n"
        f"*Time:* `{alert.get('timestamp', 'N/A')}`\n"
        f"*Source:* `{alert.get('source_ip', 'Unknown')}`\n"
        f"*Target:* `{alert.get('dest_ip', 'Unknown')}`\n"
        f"*Category:* `{alert.get('category', 'Other')}`\n"
        f"*Message:* {alert.get('message', 'N/A')}\n\n"
        f"_Sentinel IDS_"
    )


# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------

def send_email_alert(alert: dict, recipient: str | None = None) -> bool:
    """
    Send an HTML email notification for *alert*.

    Returns ``True`` on success, ``False`` on failure or missing config.
    """
    try:
        cfg = current_app.config
        smtp_server = cfg.get("SMTP_SERVER")
        smtp_port = cfg.get("SMTP_PORT", 587)
        username = cfg.get("SMTP_USERNAME")
        password = cfg.get("SMTP_PASSWORD")
        to_email = recipient or cfg.get("ALERT_EMAIL_RECIPIENT")

        if not all([smtp_server, username, password, to_email]):
            logger.debug("Email skipped: SMTP not configured")
            return False

        html = _build_email_html(alert)
        msg = MIMEMultipart("alternative")
        msg["Subject"] = (
            f"[Sentinel IDS] {alert.get('severity_label', '').upper()} "
            f"Alert - {alert.get('category', 'Unknown')}"
        )
        msg["From"] = username
        msg["To"] = to_email
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP(smtp_server, smtp_port) as server:
            server.starttls()
            server.login(username, password)
            server.sendmail(username, to_email, msg.as_string())

        logger.info("Email alert sent to %s", to_email)
        return True

    except Exception as exc:
        logger.error("Email send failed: %s", exc)
        return False


# ---------------------------------------------------------------------------
# Telegram
# ---------------------------------------------------------------------------

def send_telegram_alert(alert: dict, chat_id: str | None = None) -> bool:
    """
    Send a Telegram message notification for *alert*.

    Returns ``True`` on success, ``False`` on failure or missing config.
    """
    try:
        cfg = current_app.config
        bot_token = cfg.get("TELEGRAM_BOT_TOKEN")
        target = chat_id or cfg.get("TELEGRAM_CHAT_ID")

        if not bot_token or not target:
            logger.debug("Telegram skipped: not configured")
            return False

        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        resp = requests.post(url, json={
            "chat_id": target,
            "text": _build_telegram_text(alert),
            "parse_mode": "Markdown",
        }, timeout=10)

        if resp.status_code == 200:
            logger.info("Telegram alert sent to %s", target)
            return True

        logger.error("Telegram API %s: %s", resp.status_code, resp.text)
        return False

    except Exception as exc:
        logger.error("Telegram send failed: %s", exc)
        return False


# ---------------------------------------------------------------------------
# Fan-out
# ---------------------------------------------------------------------------

def notify_all(alert: dict, user=None) -> dict:
    """
    Dispatch *alert* to all enabled notification channels.

    If *user* is provided only that user is notified; otherwise every
    user with ``email_alerts`` or ``telegram_alerts`` enabled receives
    the notification.
    """
    results: dict[str, bool] = {}

    if user:
        if getattr(user, "email_alerts", False) and user.email:
            results["email"] = send_email_alert(alert, user.email)
        if getattr(user, "telegram_alerts", False) and user.telegram_chat_id:
            results["telegram"] = send_telegram_alert(alert, user.telegram_chat_id)
        return results

    from app.models import User
    users = User.query.filter(
        (User.email_alerts == True) | (User.telegram_alerts == True)  # noqa: E712
    ).all()

    for u in users:
        if u.email_alerts and u.email:
            send_email_alert(alert, u.email)
        if u.telegram_alerts and u.telegram_chat_id:
            send_telegram_alert(alert, u.telegram_chat_id)

    return results
