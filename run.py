"""
Sentinel IDS - Application Entry Point
=========================================

Initializes logging, creates the Flask app via the factory, seeds
demo data, loads any existing Snort log file, and starts the
development server.

For production use ``gunicorn -c gunicorn.conf.py run:app`` instead.
"""

import os
import logging
from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# Load environment variables from .env file
# ---------------------------------------------------------------------------

load_dotenv()

# ---------------------------------------------------------------------------
# Logging configuration
# ---------------------------------------------------------------------------

LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

logging.basicConfig(level=LOG_LEVEL, format=LOG_FORMAT)
logger = logging.getLogger("sentinel")

# ---------------------------------------------------------------------------
# Application bootstrap
# ---------------------------------------------------------------------------

from app import create_app, socketio  # noqa: E402
from app.modules.log_manager import generate_sample_alerts, load_log_file, process_alert  # noqa: E402
from app.modules.snort_parser import SnortLogWatcher  # noqa: E402

app = create_app()

with app.app_context():
    count = generate_sample_alerts()
    logger.info("Seeded %d sample alerts", count)

    log_path = app.config.get("SNOORT_LOG_PATH")
    if os.path.exists(log_path):
        loaded = load_log_file(log_path)
        logger.info("Loaded %d alerts from Snort log at %s", loaded, log_path)
    else:
        logger.info("No Snort log found at %s (using sample data only)", log_path)

    # Start background watcher for real-time Snort alerts
    def _on_new_alert(alert_data):
        with app.app_context():
            process_alert(alert_data)

    _watcher = SnortLogWatcher(log_path, _on_new_alert, poll_interval=3)
    _watcher.start()
    logger.info("Background Snort log watcher started for %s", log_path)

    import threading
    _watcher_thread = threading.Thread(target=_watcher.run_loop, daemon=True)
    _watcher_thread.start()
    logger.info("Watcher thread launched")

# ---------------------------------------------------------------------------
# Development server
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    logger.info("Starting Sentinel IDS on http://0.0.0.0:%d", port)
    socketio.run(
        app,
        host="0.0.0.0",
        port=port,
        debug=debug,
        allow_unsafe_werkzeug=True,
    )
