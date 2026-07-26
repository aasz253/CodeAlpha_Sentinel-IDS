"""
Sentinel IDS - Authentication Routes
======================================

Handles user login, logout, and profile management.

All routes except ``/login`` require an authenticated session
enforced by ``@login_required``.
"""

import logging
from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_user, logout_user, login_required, current_user

from app import db
from app.models import User

logger = logging.getLogger(__name__)
auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate a user and redirect to the dashboard."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password are required", "warning")
            return render_template("login.html")

        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user, remember=True)
            logger.info("User '%s' logged in", username)
            next_page = request.args.get("next")
            flash("Login successful", "success")
            return redirect(next_page or url_for("dashboard.index"))

        flash("Invalid username or password", "danger")
        logger.warning("Failed login attempt for '%s'", username)

    return render_template("login.html")


@auth_bp.route("/logout")
@login_required
def logout():
    """Log out the current user and redirect to login."""
    logger.info("User '%s' logged out", current_user.username)
    logout_user()
    flash("Logged out successfully", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    """View and update the current user's profile."""
    if request.method == "POST":
        current_user.email = request.form.get("email", "").strip() or None
        current_user.telegram_chat_id = (
            request.form.get("telegram_chat_id", "").strip() or None
        )
        current_user.email_alerts = request.form.get("email_alerts") == "on"
        current_user.telegram_alerts = request.form.get("telegram_alerts") == "on"

        new_password = request.form.get("new_password", "").strip()
        if new_password:
            current_password = request.form.get("current_password", "")
            if current_user.check_password(current_password):
                current_user.set_password(new_password)
                logger.info("Password changed for user '%s'", current_user.username)
            else:
                flash("Current password is incorrect", "danger")
                return render_template("profile.html")

        db.session.commit()
        flash("Profile updated successfully", "success")
        return redirect(url_for("auth.profile"))

    return render_template("profile.html")
