"""
Sentinel IDS - Log Viewer Route
=================================

Serves the log search / export page.
"""

from flask import Blueprint, render_template
from flask_login import login_required

logs_bp = Blueprint("logs", __name__)


@logs_bp.route("/logs")
@login_required
def logs():
    """Render the searchable, exportable log viewer."""
    return render_template("logs.html")
