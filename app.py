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
import secrets
import time
import uuid
import random

from flask import Flask, request, jsonify
from flask_cors import CORS

from config import (
    FLASK_HOST, FLASK_PORT, FLASK_DEBUG, SECRET_KEY,
    DATABASE_PATH, API_KEY_LENGTH, MAX_PROMPT_LENGTH,
    REPORTS_DIR,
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
from dashboard.routes import dashboard_bp

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("model_guard")

# ---------------------------------------------------------------------------
# Initialize Flask app
# ---------------------------------------------------------------------------
app = Flask(__name__, static_folder='static')
app.secret_key = SECRET_KEY
CORS(app)
app.register_blueprint(dashboard_bp)

# ---------------------------------------------------------------------------
# Initialize all modules
# ---------------------------------------------------------------------------
if not os.path.exists(DATABASE_PATH):
    setup_database()

os.makedirs(REPORTS_DIR, exist_ok=True)

db = ThreatDatabase()
target_model = TargetModelConnector()
threat_level_engine = ThreatLevelEngine()
behavioral_analyzer = BehavioralAnalyzer()
injection_detector = InjectionDetector()
campaign_detector = CampaignDetector()
risk_engine = RiskEngine()
reputation_engine = ReputationEngine(db)
mitigation_engine = MitigationEngine()


# ============================================================================
# API Routes
# ============================================================================

@app.route("/api/status", methods=["GET"])
def api_status():
    """Health check — Ollama connectivity + system stats."""
    target_status = target_model.get_status()
    stats = db.get_stats_summary()
    injection_status = injection_detector.get_status()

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
    # Step 3.5: Global 15-Second Reset
    # =====================================================================
    # If the user has paused for 15 seconds, clear their active tracking memory
    # to enforce the requested 15-second block/decay period.
    recent_timestamps = db.get_user_request_timestamps(user_id, window_seconds=15)
    if not recent_timestamps:
        behavioral_analyzer.trackers.pop(user_id, None)
        campaign_detector.clear_user_history(user_id)
        mitigation_engine.clear_rate_limit(user_id)

    # =====================================================================
    # Step 4: Behavioral analysis
    # =====================================================================
    # We run injection first (lightweight), then feed result to behavioral
    injection_result = injection_detector.detect(prompt)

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
    trust_score = reputation_engine.get_trust_score(user_id)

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
    user = db.get_user(user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    user["api_key"] = user["api_key"][:6] + "..." + user["api_key"][-4:]
    user_threat = threat_level_engine.get_level(user["current_risk"])

    reputation_history = reputation_engine.get_reputation_history(user_id, limit=20)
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

@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Internal server error"}), 500


# ============================================================================
# Main
# ============================================================================

if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("  MODEL GUARD — AI Security Middleware")
    logger.info("  Dynamic Risk Assessment & Adaptive Threat Mitigation")
    logger.info("=" * 60)

    target_status = target_model.get_status()
    plugin_type = target_status.get("plugin_type", "unknown")
    if target_status["healthy"]:
        logger.info("  Target Model: ✅ Connected (%s)", plugin_type)
        logger.info("  Model API:  %s (available: %s)",
                     target_status.get("base_url", "local"),
                     "✅" if target_status["model_available"] else "❌ NOT FOUND")
    else:
        logger.warning("  Target Model: ❌ Not available (%s)", plugin_type)
        logger.warning("  /api/chat will return errors until target model is running/loaded.")

    det_status = injection_detector.get_status()
    logger.info("  Injection Detector: %s (%d patterns)",
                det_status["mode"], det_status["total_patterns"])

    logger.info("  Database: %s", DATABASE_PATH)
    logger.info("  API: http://%s:%d/api/", FLASK_HOST, FLASK_PORT)
    logger.info("  Dashboard: http://%s:%d/dashboard/", FLASK_HOST, FLASK_PORT)
    logger.info("=" * 60)

    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG)
