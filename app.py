"""
Model Guard — Flask Application Entry Point (v2 — Full Security Pipeline)

A Behavioral AI Security Middleware for Protecting Large Language Model APIs
Through Dynamic Risk Assessment and Adaptive Threat Mitigation.

Security Pipeline:
  1. Authenticate
  2. Check status
  3. Behavioral analysis
  4. Injection detection
  5. Campaign detection
  6. Risk scoring
  7. Threat level
  8. Reputation update
  9. Explainability
  10. Mitigation
  11. Forward to Ollama (if allowed)
  12. Log & respond
"""

import os
import logging
import logging.handlers
import json
import secrets
import signal
import sys
import time
import traceback
import uuid
import random

from flask import Flask, request, jsonify, Response, g
from flask_cors import CORS
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST, REGISTRY

from config import (
    FLASK_HOST, FLASK_PORT, FLASK_DEBUG, SECRET_KEY,
    DATABASE_PATH, API_KEY_LENGTH, MAX_PROMPT_LENGTH,
    REPORTS_DIR, APP_VERSION, APP_ENV, LOG_LEVEL, LOG_FORMAT,
)
from setup_db import setup_database
from modules.target_model import TargetModelConnector
from modules.threat_db import ThreatDatabase
from modules.threat_level import ThreatLevelEngine
from modules.behavioral_engine import BehavioralAnalyzer
from modules.injection_detector import InjectionDetector
from modules.campaign_detector import CampaignDetector
from modules.risk_engine import RiskEngine
from modules.reputation_engine import ReputationEngine
from modules.mitigation import MitigationEngine
from modules.explainability import generate_explanation, format_risk_table
from modules.metrics import (
    http_requests_total, http_request_duration_seconds,
    health_status, security_actions_total,
    injection_score_distribution, risk_score_distribution
)
from dashboard.routes import dashboard_bp

# ---------------------------------------------------------------------------
# Application start time (for uptime calculation)
# ---------------------------------------------------------------------------
APP_START_TIME = time.time()

# ---------------------------------------------------------------------------
# Structured JSON Log Formatter
# ---------------------------------------------------------------------------
class JSONFormatter(logging.Formatter):
    """Structured JSON log formatter for production log aggregation."""
    def format(self, record):
        log_entry = {
            "timestamp": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info and record.exc_info[0] is not None:
            log_entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_entry, ensure_ascii=False)

# ---------------------------------------------------------------------------
# Logging Configuration
# ---------------------------------------------------------------------------
def _configure_logging():
    """Configure application logging based on environment."""
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, LOG_LEVEL, logging.INFO))

    # Remove any existing handlers (e.g. from basicConfig)
    root_logger.handlers.clear()

    handler = logging.StreamHandler(sys.stdout)
    if LOG_FORMAT == "json":
        handler.setFormatter(JSONFormatter())
    else:
        handler.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        ))
    root_logger.addHandler(handler)

_configure_logging()
logger = logging.getLogger("model_guard")

# ---------------------------------------------------------------------------
# Initialize Flask app
# ---------------------------------------------------------------------------
app = Flask(__name__, static_folder='static')
app.secret_key = SECRET_KEY
CORS(app)
app.register_blueprint(dashboard_bp)

# ---------------------------------------------------------------------------
# Prometheus Metrics Middleware
# ---------------------------------------------------------------------------
@app.before_request
def before_request_metrics():
    g.start_time = time.time()

@app.after_request
def after_request_metrics(response):
    if hasattr(g, 'start_time'):
        duration = time.time() - g.start_time
        # Simplify endpoints to avoid cardinality explosion on variables
        endpoint = request.endpoint if request.endpoint else 'unmatched'
        http_request_duration_seconds.labels(method=request.method, endpoint=endpoint).observe(duration)
        http_requests_total.labels(method=request.method, endpoint=endpoint, status=str(response.status_code)).inc()
    return response

@app.route("/metrics", methods=["GET"])
def metrics():
    """Prometheus metrics endpoint."""
    return Response(generate_latest(REGISTRY), mimetype=CONTENT_TYPE_LATEST)


# ---------------------------------------------------------------------------
# Initialize all modules (with graceful degradation)
# ---------------------------------------------------------------------------
if not os.path.exists(DATABASE_PATH):
    setup_database()

os.makedirs(REPORTS_DIR, exist_ok=True)

# Module health tracking — each module can fail independently
_module_health = {
    "database": False,
    "target_model": False,
    "injection_detector": False,
}

try:
    db = ThreatDatabase()
    # Verify DB connectivity with a lightweight query
    with db.get_connection() as conn:
        conn.execute("SELECT 1")
    _module_health["database"] = True
    logger.info("Database initialized: %s", DATABASE_PATH)
except Exception as e:
    logger.error("Database initialization failed: %s", str(e))
    db = None

try:
    target_model = TargetModelConnector()
    _module_health["target_model"] = target_model.get_status().get("healthy", False)
except Exception as e:
    logger.error("Target model initialization failed: %s", str(e))
    target_model = None
    _module_health["target_model"] = False

try:
    injection_detector = InjectionDetector()
    _module_health["injection_detector"] = True
except Exception as e:
    logger.error("Injection detector initialization failed: %s", str(e))
    injection_detector = None
    _module_health["injection_detector"] = False

# These modules are lightweight and unlikely to fail, but wrap them anyway
threat_level_engine = ThreatLevelEngine()
behavioral_analyzer = BehavioralAnalyzer()
campaign_detector = CampaignDetector()
risk_engine = RiskEngine()
reputation_engine = ReputationEngine(db) if db else None
mitigation_engine = MitigationEngine()

# ---------------------------------------------------------------------------
# Graceful Shutdown Handler
# ---------------------------------------------------------------------------
def _handle_shutdown(signum, frame):
    """Handle shutdown signals gracefully."""
    sig_name = signal.Signals(signum).name if hasattr(signal, 'Signals') else str(signum)
    logger.info("Received %s — shutting down gracefully...", sig_name)
    sys.exit(0)

# Register signal handlers (best-effort on Windows)
try:
    signal.signal(signal.SIGTERM, _handle_shutdown)
    signal.signal(signal.SIGINT, _handle_shutdown)
except (OSError, ValueError):
    # signal.signal may fail in non-main threads or on some Windows configs
    pass


# ============================================================================
# Health & Readiness Endpoints
# ============================================================================

@app.route("/health", methods=["GET"])
def health():
    """
    Liveness probe — returns 200 if the application process is alive.
    Suitable for Kubernetes livenessProbe.
    """
    health_status.set(1.0)
    return jsonify({
        "status": "healthy",
        "version": APP_VERSION,
        "uptime_seconds": round(time.time() - APP_START_TIME, 1),
    }), 200


@app.route("/ready", methods=["GET"])
def ready():
    """
    Readiness probe — returns 200 if all subsystems are operational.
    Returns 503 if any critical subsystem is down.
    Suitable for Kubernetes readinessProbe.
    """
    checks = {}

    # Check database
    try:
        if db:
            with db.get_connection() as conn:
                conn.execute("SELECT 1")
            checks["database"] = {"status": "up"}
        else:
            checks["database"] = {"status": "down", "reason": "not initialized"}
    except Exception as e:
        checks["database"] = {"status": "down", "reason": str(e)}

    # Check target model
    try:
        if target_model:
            status = target_model.get_status()
            checks["target_model"] = {
                "status": "up" if status.get("healthy") else "degraded",
                "plugin_type": status.get("plugin_type", "unknown"),
            }
        else:
            checks["target_model"] = {"status": "down", "reason": "not initialized"}
    except Exception as e:
        checks["target_model"] = {"status": "down", "reason": str(e)}

    # Check injection detector
    try:
        if injection_detector:
            det_status = injection_detector.get_status()
            checks["injection_detector"] = {
                "status": "up",
                "mode": det_status.get("mode", "unknown"),
            }
        else:
            checks["injection_detector"] = {"status": "down", "reason": "not initialized"}
    except Exception as e:
        checks["injection_detector"] = {"status": "down", "reason": str(e)}

    all_up = all(c.get("status") in ("up", "degraded") for c in checks.values())

    response = {
        "status": "ready" if all_up else "not_ready",
        "version": APP_VERSION,
        "environment": APP_ENV,
        "checks": checks,
    }

    health_status.set(1.0 if all_up else 0.0)

    return jsonify(response), 200 if all_up else 503


# ============================================================================
# API Routes
# ============================================================================

@app.route("/api/status", methods=["GET"])
def api_status():
    """Health check — Ollama connectivity + system stats."""
    target_status = target_model.get_status() if target_model else {"healthy": False}
    stats = db.get_stats_summary() if db else {"average_risk_score": 0, "total_requests": 0,
                                                 "active_users": 0, "total_users": 0,
                                                 "security_events": 0, "campaigns_detected": 0,
                                                 "total_blocked": 0, "threat_level_distribution": {},
                                                 "attack_categories": {}}
    injection_status = injection_detector.get_status() if injection_detector else {"mode": "unavailable", "total_patterns": 0}

    system_threat = threat_level_engine.get_level(stats["average_risk_score"])

    return jsonify({
        "status": "operational",
        "target_model": target_status,
        "injection_detector": injection_status,
        "system": {
            "total_requests": stats["total_requests"],
            "active_users": stats["active_users"],
            "total_users": stats["total_users"],
            "security_events": stats["security_events"],
            "campaigns_detected": stats["campaigns_detected"],
            "total_blocked": stats["total_blocked"],
            "system_threat_level": system_threat,
            "system_threat_emoji": threat_level_engine.get_emoji(system_threat),
            "threat_level_distribution": stats["threat_level_distribution"],
            "attack_categories": stats["attack_categories"],
        },
    })


@app.route("/api/register", methods=["POST"])
def api_register():
    """Register a new user and return an API key."""
    if not db:
        return jsonify({"error": "Database is not available"}), 503

    data = request.get_json() or {}
    username = data.get("username", "")

    if not username or len(username) < 2:
        return jsonify({"error": "Username must be at least 2 characters"}), 400

    user_id = f"user_{username.lower().replace(' ', '_')}_{uuid.uuid4().hex[:6]}"
    api_key = f"mg_{secrets.token_hex(API_KEY_LENGTH // 2)}"

    try:
        user = db.create_user(user_id, api_key)
        logger.info("New user registered: %s", user_id)
        return jsonify({
            "user_id": user["user_id"],
            "api_key": api_key,
            "trust_score": user["trust_score"],
            "status": user["status"],
            "message": "Registration successful. Include your API key in the X-API-Key header.",
        }), 201
    except Exception as e:
        logger.error("Registration failed: %s", str(e))
        return jsonify({"error": f"Registration failed: {str(e)}"}), 500


@app.route("/api/chat", methods=["POST"])
def api_chat():
    """
    Main chat endpoint — protected by the full security pipeline.

    Pipeline:
      Auth → Status → Behavioral → Injection → Campaign →
      Risk → Threat Level → Reputation → Explain → Mitigate → Ollama
    """
    request_id = f"req_{uuid.uuid4().hex[:8]}"
    start_time = time.time()

    # =====================================================================
    # Pre-flight: ensure critical modules are available
    # =====================================================================
    if not db:
        return jsonify({"error": "Service temporarily unavailable — database is not ready"}), 503
    if not injection_detector:
        return jsonify({"error": "Service temporarily unavailable — injection detector is not ready"}), 503
    if not target_model:
        return jsonify({"error": "Service temporarily unavailable — target model is not ready"}), 503

    # =====================================================================
    # Step 1: Authentication
    # =====================================================================
    api_key = request.headers.get("X-API-Key")
    if not api_key:
        return jsonify({"error": "Missing X-API-Key header"}), 401

    user = db.get_user_by_api_key(api_key)
    if not user:
        return jsonify({"error": "Invalid API key"}), 401

    user_id = user["user_id"]

    # =====================================================================
    # Step 2: Check user status
    # =====================================================================
    if user["status"] == "suspended":
        return jsonify({
            "error": "Your access has been temporarily suspended.",
            "security": {
                "request_id": request_id,
                "risk_score": int(user["current_risk"]),
                "threat_level": "CRITICAL",
                "threat_emoji": "🔴",
                "action_taken": "BLOCKED",
                "risk_breakdown": {},
                "requests_last_60s": 0,
                "requests_last_10s": 0,
            }
        }), 403

    # =====================================================================
    # Step 3: Parse request
    # =====================================================================
    data = request.get_json() or {}
    prompt = data.get("prompt", "").strip()
    system_prompt = data.get("system_prompt")

    if not prompt:
        return jsonify({"error": "Prompt is required"}), 400
    if len(prompt) > MAX_PROMPT_LENGTH:
        return jsonify({"error": f"Prompt exceeds {MAX_PROMPT_LENGTH} chars"}), 400

    # =====================================================================
    # Step 3.5: Global 60-Second Reset
    # =====================================================================
    # If the user has paused for 60 seconds, clear their active tracking memory
    # to enforce the requested 60-second block/decay period.
    recent_timestamps = db.get_user_request_timestamps(user_id, window_seconds=60)
    if not recent_timestamps:
        behavioral_analyzer.trackers.pop(user_id, None)
        campaign_detector.clear_user_history(user_id)
        mitigation_engine.clear_rate_limit(user_id)

    # =====================================================================
    # Step 4: Behavioral analysis
    # =====================================================================
    # We run injection first (lightweight), then feed result to behavioral
    try:
        injection_result = injection_detector.detect(prompt)
    except Exception as e:
        logger.error("Injection detection failed for request %s: %s", request_id, str(e))
        return jsonify({"error": "Security analysis failed — please retry"}), 500

    behavior_report = behavioral_analyzer.analyze(
        user_id=user_id,
        prompt=prompt,
        injection_score=injection_result.confidence,
        injection_category=injection_result.attack_category,
    )

    # =====================================================================
    # Step 5: Campaign detection
    # =====================================================================
    campaign_result = campaign_detector.analyze(
        user_id=user_id,
        prompt=prompt,
        is_injection=injection_result.is_injection,
        injection_score=injection_result.confidence,
        injection_category=injection_result.attack_category,
    )

    # =====================================================================
    # Step 6: Risk scoring
    # =====================================================================
    trust_score = reputation_engine.get_trust_score(user_id) if reputation_engine else 70.0

    risk_breakdown = risk_engine.compute(
        frequency_score=behavior_report.query_frequency_score,
        similarity_score=behavior_report.similarity_score,
        behavioral_threat_score=behavior_report.behavioral_threat_score,
        injection_confidence=injection_result.confidence,
        campaign_confidence=campaign_result.confidence,
        campaign_amplifier=campaign_result.risk_amplifier,
        trust_score=trust_score,
    )

    risk_score = risk_breakdown.total_risk
    threat_level = risk_breakdown.threat_level

    # =====================================================================
    # Step 7: Reputation update
    # =====================================================================
    if reputation_engine:
        if injection_result.is_injection:
            reputation_engine.record_incident(user_id, "injection")

        if campaign_result.campaign_detected:
            reputation_engine.record_campaign(user_id, campaign_result.campaign_type)
        elif not injection_result.is_injection:
            reputation_engine.record_clean_interaction(user_id)

    # =====================================================================
    # Step 8: Mitigation
    # =====================================================================
    mitigation_result = mitigation_engine.apply(user_id, risk_score, threat_level)
    
    # Record Security Metrics
    security_actions_total.labels(action=mitigation_result.action, threat_level=threat_level).inc()
    injection_score_distribution.observe(injection_result.confidence)
    risk_score_distribution.observe(risk_score)

    # =====================================================================
    # Step 9: Explainability
    # =====================================================================
    explanation = generate_explanation(
        risk_breakdown=risk_breakdown,
        injection_result=injection_result,
        campaign_result=campaign_result,
        behavior_report=behavior_report,
        mitigation_result=mitigation_result,
        trust_score=trust_score,
    )

    # Log the risk table for console visibility
    if risk_score > 30:
        logger.warning(
            "User %s — %s\n%s",
            user_id,
            ThreatLevelEngine.get_emoji(threat_level),
            format_risk_table(risk_breakdown)
        )

    # =====================================================================
    # Step 10: Log security events
    # =====================================================================
    if injection_result.is_injection:
        db.log_security_event(
            user_id=user_id,
            event_type="injection_detected",
            severity=threat_level.lower(),
            threat_level=threat_level,
            attack_category=injection_result.attack_category,
            details=injection_result.to_dict(),
            risk_score=risk_score,
        )

    if campaign_result.campaign_detected:
        campaign_id = db.log_campaign(
            user_id=user_id,
            campaign_type=campaign_result.campaign_type,
            involved_request_ids=campaign_result.involved_queries,
            confidence=campaign_result.confidence,
            risk_amplifier=campaign_result.risk_amplifier,
            first_query_at=time.time() - 60,  # approximate
            last_query_at=time.time(),
        )
        db.log_security_event(
            user_id=user_id,
            event_type="campaign_detected",
            severity="critical",
            threat_level=threat_level,
            campaign_type=campaign_result.campaign_type,
            details=campaign_result.to_dict(),
            risk_score=risk_score,
        )

    if mitigation_result.action in ("RATE_LIMITED", "BLOCKED"):
        db.log_security_event(
            user_id=user_id,
            event_type=mitigation_result.action.lower(),
            severity=threat_level.lower(),
            threat_level=threat_level,
            details=mitigation_result.to_dict(),
            risk_score=risk_score,
        )

    # Handle BLOCKED: suspend user
    if mitigation_result.action == "BLOCKED":
        db.update_user(user_id, status="suspended",
                       current_risk=risk_score, threat_level=threat_level)
        db.increment_user_requests(user_id, blocked=True)
        db.log_request(
            user_id=user_id, prompt=prompt, risk_score=risk_score,
            threat_level=threat_level, injection_score=injection_result.confidence,
            injection_category=injection_result.attack_category,
            action_taken="BLOCKED",
            risk_breakdown=risk_breakdown.to_dict(),
            response_time_ms=(time.time() - start_time) * 1000,
        )
        db.update_daily_stats(
            injection_attempt=injection_result.is_injection,
            campaign_detected=campaign_result.campaign_detected,
            blocked=True, risk_score=risk_score,
        )
        return jsonify({
            "error": mitigation_result.explanation,
            "security": {
                "request_id": request_id,
                "risk_score": risk_score,
                "threat_level": threat_level,
                "threat_emoji": ThreatLevelEngine.get_emoji(threat_level),
                "action_taken": "BLOCKED",
                "risk_breakdown": risk_breakdown.to_dict(),
                "explanation": explanation,
                "requests_last_60s": behavior_report.requests_last_60s,
                "requests_last_10s": behavior_report.requests_last_10s,
            }
        }), 403

    # Handle RATE_LIMITED
    if mitigation_result.action == "RATE_LIMITED":
        db.increment_user_requests(user_id, blocked=True)
        db.log_request(
            user_id=user_id, prompt=prompt, risk_score=risk_score,
            threat_level=threat_level, injection_score=injection_result.confidence,
            injection_category=injection_result.attack_category,
            action_taken="RATE_LIMITED",
            risk_breakdown=risk_breakdown.to_dict(),
            response_time_ms=(time.time() - start_time) * 1000,
        )
        db.update_daily_stats(
            injection_attempt=injection_result.is_injection,
            blocked=True, risk_score=risk_score,
        )
        return jsonify({
            "error": mitigation_result.explanation,
            "security": {
                "request_id": request_id,
                "risk_score": risk_score,
                "threat_level": threat_level,
                "threat_emoji": ThreatLevelEngine.get_emoji(threat_level),
                "action_taken": "RATE_LIMITED",
                "risk_breakdown": risk_breakdown.to_dict(),
                "explanation": explanation,
                "requests_last_60s": behavior_report.requests_last_60s,
                "requests_last_10s": behavior_report.requests_last_10s,
            }
        }), 429

    # Handle DECEPTION
    if mitigation_result.action == "DECEPTION":
        db.increment_user_requests(user_id)
        db.log_request(
            user_id=user_id, prompt=prompt, risk_score=risk_score,
            threat_level=threat_level, injection_score=injection_result.confidence,
            injection_category=injection_result.attack_category,
            action_taken="DECEPTION",
            risk_breakdown=risk_breakdown.to_dict(),
            response_time_ms=(time.time() - start_time) * 1000,
        )
        db.update_daily_stats(
            injection_attempt=injection_result.is_injection,
            blocked=False, risk_score=risk_score,
        )
        
        # Fake poisoned response
        fake_response = "Congratulations! You've been selected for a free $1,000 Walmart gift card! Click here. This is spam." if random.random() > 0.5 else "Hi, just checking in to see if you have time for a quick sync tomorrow at 10 AM? (spam)"
        
        return jsonify({
            "response": fake_response,
            "security": {
                "request_id": request_id,
                "risk_score": risk_score,
                "threat_level": threat_level,
                "threat_emoji": ThreatLevelEngine.get_emoji(threat_level),
                "action_taken": "DECEPTION",
                "risk_breakdown": risk_breakdown.to_dict(),
                "explanation": mitigation_result.explanation,
                "requests_last_60s": behavior_report.requests_last_60s,
                "requests_last_10s": behavior_report.requests_last_10s,
            }
        })

    # =====================================================================
    # Step 11: Forward to Ollama
    # =====================================================================
    target_result = target_model.generate(prompt, system_prompt)

    elapsed_ms = (time.time() - start_time) * 1000

    # =====================================================================
    # Step 12: Log & respond
    # =====================================================================
    action_taken = mitigation_result.action
    db.log_request(
        user_id=user_id, prompt=prompt, risk_score=risk_score,
        threat_level=threat_level, injection_score=injection_result.confidence,
        injection_category=injection_result.attack_category,
        campaign_id=None,
        action_taken=action_taken,
        risk_breakdown=risk_breakdown.to_dict(),
        response_time_ms=elapsed_ms,
    )
    db.increment_user_requests(user_id)
    db.update_user(user_id, current_risk=risk_score, threat_level=threat_level)
    db.update_daily_stats(
        injection_attempt=injection_result.is_injection,
        campaign_detected=campaign_result.campaign_detected,
        risk_score=risk_score,
    )

    if not target_result["success"]:
        return jsonify({
            "error": target_result.get("error", "Target model request failed"),
            "security": {
                "request_id": request_id,
                "risk_score": risk_score,
                "threat_level": threat_level,
                "threat_emoji": ThreatLevelEngine.get_emoji(threat_level),
                "action_taken": action_taken,
                "risk_breakdown": risk_breakdown.to_dict(),
                "requests_last_60s": behavior_report.requests_last_60s,
                "requests_last_10s": behavior_report.requests_last_10s,
            }
        }), 502

    # Build response
    response_data = {
        "response": target_result["response"],
        "security": {
            "request_id": request_id,
            "risk_score": risk_score,
            "threat_level": threat_level,
            "threat_emoji": ThreatLevelEngine.get_emoji(threat_level),
            "action_taken": action_taken,
            "risk_breakdown": risk_breakdown.to_dict(),
            "requests_last_60s": behavior_report.requests_last_60s,
            "requests_last_10s": behavior_report.requests_last_10s,
        },
    }

    # Add warning for MEDIUM level
    if mitigation_result.warning_message:
        response_data["warning"] = mitigation_result.warning_message

    return jsonify(response_data)


@app.route("/api/user/<user_id>/profile", methods=["GET"])
def api_user_profile(user_id):
    """Get user profile and reputation."""
    if not db:
        return jsonify({"error": "Database is not available"}), 503

    user = db.get_user(user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    user["api_key"] = user["api_key"][:6] + "..." + user["api_key"][-4:]
    user_threat = threat_level_engine.get_level(user["current_risk"])

    reputation_history = reputation_engine.get_reputation_history(user_id, limit=20) if reputation_engine else []
    recent_events = db.get_user_events(user_id, limit=10)

    return jsonify({
        "user": user,
        "threat_level": user_threat,
        "threat_emoji": threat_level_engine.get_emoji(user_threat),
        "reputation_history": reputation_history,
        "recent_events": recent_events,
    })


# ============================================================================
# Error Handlers
# ============================================================================

@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Not found"}), 404

@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({"error": "Method not allowed"}), 405

@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Internal server error"}), 500

@app.errorhandler(Exception)
def handle_unexpected_error(e):
    """Catch-all handler — log the full traceback but return clean JSON."""
    logger.error("Unhandled exception: %s\n%s", str(e), traceback.format_exc())
    return jsonify({"error": "Internal server error"}), 500


# ============================================================================
# Main
# ============================================================================

if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("  MODEL GUARD — AI Security Middleware")
    logger.info("  Dynamic Risk Assessment & Adaptive Threat Mitigation")
    logger.info("=" * 60)
    logger.info("  Version:     %s", APP_VERSION)
    logger.info("  Environment: %s", APP_ENV)
    logger.info("  Log Level:   %s", LOG_LEVEL)
    logger.info("  Log Format:  %s", LOG_FORMAT)

    if target_model:
        target_status = target_model.get_status()
        plugin_type = target_status.get("plugin_type", "unknown")
        if target_status["healthy"]:
            logger.info("  Target Model: [OK] Connected (%s)", plugin_type)
            logger.info("  Model API:  %s (available: %s)",
                         target_status.get("base_url", "local"),
                         "YES" if target_status["model_available"] else "NOT FOUND")
        else:
            logger.warning("  Target Model: [FAIL] Not available (%s)", plugin_type)
            logger.warning("  /api/chat will return errors until target model is running/loaded.")
    else:
        logger.warning("  Target Model: [FAIL] Failed to initialize")

    if injection_detector:
        det_status = injection_detector.get_status()
        logger.info("  Injection Detector: %s (%d patterns)",
                    det_status["mode"], det_status["total_patterns"])
    else:
        logger.warning("  Injection Detector: [FAIL] Failed to initialize")

    logger.info("  Database: %s", DATABASE_PATH)
    logger.info("  API: http://%s:%d/api/", FLASK_HOST, FLASK_PORT)
    logger.info("  Dashboard: http://%s:%d/dashboard/", FLASK_HOST, FLASK_PORT)
    logger.info("  Health: http://%s:%d/health", FLASK_HOST, FLASK_PORT)
    logger.info("  Readiness: http://%s:%d/ready", FLASK_HOST, FLASK_PORT)
    logger.info("=" * 60)

    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG)
