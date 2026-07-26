"""
Sentinel IDS - Firewall / Block Routes
========================================

API endpoints for blocking and unblocking attacker IPs.
Requires admin role.
"""

from flask import Blueprint, jsonify, request
from flask_login import login_required, current_user

from app.modules.firewall import block_ip, unblock_ip, get_blocked_ips, check_blocked

firewall_bp = Blueprint("firewall", __name__)


@firewall_bp.route("/api/block", methods=["POST"])
@login_required
def block():
    """Block an IP address via iptables."""
    if current_user.role != "admin":
        return jsonify({"success": False, "message": "Admin access required"}), 403

    data = request.get_json() or {}
    ip = data.get("ip", "").strip()
    if not ip:
        return jsonify({"success": False, "message": "No IP provided"}), 400

    result = block_ip(ip)
    return jsonify(result)


@firewall_bp.route("/api/unblock", methods=["POST"])
@login_required
def unblock():
    """Unblock a previously blocked IP."""
    if current_user.role != "admin":
        return jsonify({"success": False, "message": "Admin access required"}), 403

    data = request.get_json() or {}
    ip = data.get("ip", "").strip()
    if not ip:
        return jsonify({"success": False, "message": "No IP provided"}), 400

    result = unblock_ip(ip)
    return jsonify(result)


@firewall_bp.route("/api/blocked-ips")
@login_required
def blocked_list():
    """Return list of currently blocked IPs."""
    ips = get_blocked_ips()
    return jsonify({"blocked_ips": ips})


@firewall_bp.route("/api/check-blocked/<ip>")
@login_required
def check_block(ip):
    """Check if a specific IP is blocked."""
    return jsonify({"ip": ip, "blocked": check_blocked(ip)})
