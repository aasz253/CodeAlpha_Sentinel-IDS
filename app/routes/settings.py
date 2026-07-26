"""
Sentinel IDS - Settings Route
================================

Serves the settings / profile configuration page.
"""

from flask import Blueprint, render_template
from flask_login import login_required

settings_bp = Blueprint("settings", __name__)


@settings_bp.route("/settings-page")
@login_required
def settings_page():
    """Render the application settings page."""
    return render_template("settings.html")
