"""
Sentinel IDS - Gunicorn Configuration
========================================

Production WSGI server config.  Use with::

    gunicorn -c gunicorn.conf.py run:app

Adjust ``workers`` to ``(2 * CPU_cores) + 1`` for your deployment.
"""

import os
import multiprocessing

bind = os.environ.get("BIND", "0.0.0.0:5000")
workers = int(os.environ.get("WORKERS", multiprocessing.cpu_count() * 2 + 1))
worker_class = "gthread"
threads = int(os.environ.get("THREADS", "4"))
timeout = int(os.environ.get("TIMEOUT", "120"))
keepalive = 5
accesslog = os.environ.get("ACCESS_LOG", "logs/access.log")
errorlog = os.environ.get("ERROR_LOG", "logs/error.log")
loglevel = os.environ.get("LOG_LEVEL", "info").lower()
preload_app = True
