"""
Sentinel IDS - Report & PCAP Routes
======================================

API endpoints for generating PDF reports and managing PCAP captures.
"""

import os
from flask import Blueprint, jsonify, send_file, request
from flask_login import login_required

from app.models import Alert
from app.modules.report_generator import generate_report, list_reports, REPORTS_DIR
from app.modules.pcap_capture import (
    capture_pcap, capture_for_ip, list_captures, delete_capture, PCAP_DIR,
)

reports_bp = Blueprint("reports", __name__)


# --- PDF Reports ---

@reports_bp.route("/api/reports/generate", methods=["POST"])
@login_required
def gen_report():
    """Generate a new PDF report from current alert data."""
    alerts = [a.to_dict() for a in Alert.query.order_by(Alert.timestamp.desc()).limit(500).all()]

    from sqlalchemy import func, desc
    from app import db

    total = Alert.query.count()
    severity_counts = dict(
        db.session.query(Alert.severity_label, func.count(Alert.id))
        .group_by(Alert.severity_label).all()
    )
    category_counts = [
        {"category": c, "count": n}
        for c, n in db.session.query(Alert.category, func.count(Alert.id))
        .group_by(Alert.category).order_by(desc(func.count(Alert.id))).limit(10).all()
    ]

    stats = {
        "total_alerts": total,
        "today_alerts": 0,
        "severity": severity_counts,
        "categories": category_counts,
    }

    filepath = generate_report(alerts, stats)
    filename = os.path.basename(filepath)
    return jsonify({"success": True, "filename": filename, "message": "Report generated"})


@reports_bp.route("/api/reports")
@login_required
def get_reports():
    """List all generated reports."""
    return jsonify({"reports": list_reports()})


@reports_bp.route("/api/reports/download/<filename>")
@login_required
def download_report(filename):
    """Download a generated PDF report."""
    filepath = os.path.join(REPORTS_DIR, filename)
    if os.path.exists(filepath) and filename.endswith(".pdf"):
        return send_file(filepath, as_attachment=True, mimetype="application/pdf")
    return jsonify({"error": "Report not found"}), 404


# --- PCAP Captures ---

@reports_bp.route("/api/pcap/capture", methods=["POST"])
@login_required
def start_capture():
    """Start a new packet capture."""
    data = request.get_json() or {}
    ip = data.get("ip")
    interface = data.get("interface", "wlan0")
    duration = data.get("duration", 30)

    if ip:
        result = capture_for_ip(ip, interface=interface, duration=duration)
    else:
        result = capture_pcap(interface=interface, duration=duration)

    return jsonify(result)


@reports_bp.route("/api/pcap/list")
@login_required
def get_captures():
    """List all saved PCAP files."""
    return jsonify({"captures": list_captures()})


@reports_bp.route("/api/pcap/download/<filename>")
@login_required
def download_pcap(filename):
    """Download a PCAP file."""
    filepath = os.path.join(PCAP_DIR, filename)
    if os.path.exists(filepath) and filename.endswith(".pcap"):
        return send_file(filepath, as_attachment=True, mimetype="application/octet-stream")
    return jsonify({"error": "Capture not found"}), 404


@reports_bp.route("/api/pcap/delete/<filename>", methods=["DELETE"])
@login_required
def remove_pcap(filename):
    """Delete a PCAP file."""
    if delete_capture(filename):
        return jsonify({"success": True})
    return jsonify({"success": False, "message": "File not found"}), 404
