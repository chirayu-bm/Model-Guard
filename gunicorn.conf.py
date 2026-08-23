"""
Model Guard — Gunicorn Configuration

Production WSGI server configuration for containerized deployment.
Used by: Docker CMD / Kubernetes pods.

Note: workers=1 is intentional — the application maintains in-memory state
(behavioral_analyzer.trackers, campaign_detector history, mitigation rate limits)
that is not shared across processes. Multiple workers would create isolated
state islands, breaking session-based threat detection.
"""

import os
import multiprocessing

# ---------------------------------------------------------------------------
# Server Socket
# ---------------------------------------------------------------------------
bind = os.environ.get("GUNICORN_BIND", "0.0.0.0:5000")

# ---------------------------------------------------------------------------
# Worker Processes
# ---------------------------------------------------------------------------
# MUST be 1 — app uses in-memory state for behavioral tracking.
# If horizontal scaling is needed, use multiple container replicas
# behind a load balancer with sticky sessions.
workers = 1

# Use sync worker — the ML inference is CPU-bound, not I/O-bound.
worker_class = "sync"

# ---------------------------------------------------------------------------
# Timeouts
# ---------------------------------------------------------------------------
# ML model inference (DeBERTa + Jailbreak classifier) can take a few seconds
# on cold start. Allow generous timeout.
timeout = 120

# Graceful shutdown timeout
graceful_timeout = 30

# Keep-alive connections
keepalive = 5

# ---------------------------------------------------------------------------
# Preload
# ---------------------------------------------------------------------------
# Load app before forking workers — loads ML models once, not per-worker.
preload_app = True

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
# Log to stdout/stderr for container log collection
accesslog = "-"
errorlog = "-"
loglevel = os.environ.get("LOG_LEVEL", "info").lower()

# Use a simpler access log format
access_log_format = '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s "%(f)s" %(D)sμs'

# ---------------------------------------------------------------------------
# Process Naming
# ---------------------------------------------------------------------------
proc_name = "model-guard"

# ---------------------------------------------------------------------------
# Server Hooks
# ---------------------------------------------------------------------------
def on_starting(server):
    """Called just before the master process is initialized."""
    server.log.info("Model Guard starting with gunicorn...")

def on_exit(server):
    """Called just before exiting gunicorn."""
    server.log.info("Model Guard shutting down gracefully.")
