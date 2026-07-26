"""
Sentinel IDS - Dashboard Page Routes
======================================

Serves the main HTML views: dashboard overview, alerts table,
attack timeline, top attackers, and settings.
"""

from flask import Blueprint, render_template
from flask_login import login_required, current_user

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
@login_required
def index():
    """Main security dashboard with charts and statistics."""
    return render_template("dashboard.html", user=current_user)


@dashboard_bp.route("/alerts")
@login_required
def alerts():
    """Live alert table with search, filter, and acknowledge."""
    return render_template("alerts.html", user=current_user)


@dashboard_bp.route("/timeline")
@login_required
def timeline():
    """Chronological attack timeline view."""
    return render_template("timeline.html", user=current_user)


@dashboard_bp.route("/top-attackers")
@login_required
def top_attackers():
    """Ranked list of most active attacking IPs."""
    return render_template("top_attackers.html", user=current_user)


@dashboard_bp.route("/settings")
@login_required
def settings():
    """Application configuration and notification settings."""
    return render_template("settings.html", user=current_user)
