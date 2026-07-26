"""
Sentinel IDS - Application Factory
===================================

Flask application factory that initializes all extensions, registers
blueprints, sets up error handlers, and seeds the database with a
default admin user on first run.

Usage::

    from app import create_app
    app = create_app()
    app.run()
"""

import os
import logging
from flask import Flask, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_socketio import SocketIO
from apscheduler.schedulers.background import BackgroundScheduler

db = SQLAlchemy()
login_manager = LoginManager()
socketio = SocketIO(async_mode="threading", cors_allowed_origins="*")
scheduler = BackgroundScheduler()

logger = logging.getLogger(__name__)


def _register_blueprints(app: Flask) -> None:
    """Import and register all Flask blueprints."""
    from app.routes.auth import auth_bp
    from app.routes.dashboard import dashboard_bp
    from app.routes.api import api_bp
    from app.routes.logs import logs_bp
    from app.routes.settings import settings_bp
    from app.routes.firewall import firewall_bp
    from app.routes.reports import reports_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(api_bp, url_prefix="/api")
    app.register_blueprint(logs_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(firewall_bp)
    app.register_blueprint(reports_bp)


def _register_error_handlers(app: Flask) -> None:
    """Register global error handlers returning JSON for API routes."""

    @app.errorhandler(404)
    def not_found(error):
        if "/api/" in str(error):
            return jsonify({"error": "Resource not found"}), 404
        from flask import redirect, url_for
        return redirect(url_for("dashboard.index"))

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        logger.error("Internal server error: %s", error)
        return jsonify({"error": "Internal server error"}), 500

    @app.errorhandler(403)
    def forbidden(error):
        return jsonify({"error": "Forbidden"}), 403


def _seed_database() -> None:
    """Create the default admin user if it does not exist."""
    from app.models import User

    if not User.query.filter_by(username="admin").first():
        admin = User(username="admin", role="admin", email="admin@sentinel.local")
        admin.set_password("admin123")
        db.session.add(admin)
        db.session.commit()
        logger.info("Default admin user created (admin / admin123)")


def create_app(config_name: str | None = None) -> Flask:
    """
    Application factory.

    Args:
        config_name: Optional name of a config class to use.
                     Defaults to ``app.config.Config``.

    Returns:
        Configured Flask application instance.
    """
    app = Flask(__name__)

    if config_name:
        app.config.from_object(config_name)
    else:
        app.config.from_object("app.config.Config")

    # --- Extensions ---
    db.init_app(app)
    login_manager.init_app(app)
    socketio.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "warning"

    # --- Blueprints & error handlers ---
    _register_blueprints(app)
    _register_error_handlers(app)

    # --- Database setup ---
    with app.app_context():
        db.create_all()
        _seed_database()

    # --- Scheduler ---
    if not scheduler.running:
        scheduler.start()

    # --- Health check endpoint ---
    @app.route("/health")
    def health():
        return jsonify({"status": "ok", "service": "sentinel-ids"}), 200

    return app
