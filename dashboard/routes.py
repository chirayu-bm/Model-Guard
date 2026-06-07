"""
Module 11 — Security Analytics Dashboard Routes

Page routes for the 6 dashboard views + JSON API endpoints for chart data.
"""

from flask import Blueprint, render_template, jsonify, request

from modules.threat_db import ThreatDatabase
from modules.threat_level import ThreatLevelEngine

dashboard_bp = Blueprint(
    'dashboard', __name__,
    template_folder='templates',
    url_prefix='/dashboard',
)

db = ThreatDatabase()


# ============================================================================
# Page Routes
# ============================================================================

@dashboard_bp.route('/')
def overview():
    """System overview page."""
    stats = db.get_stats_summary()
    system_threat = ThreatLevelEngine.get_level(stats["average_risk_score"])
    return render_template('overview.html',
        page='overview',
        stats=stats,
        system_threat=system_threat,
        system_emoji=ThreatLevelEngine.get_emoji(system_threat),
    )


@dashboard_bp.route('/live')
def live_monitor():
    """Real-time request monitoring page."""
    return render_template('live_monitor.html', page='live')


@dashboard_bp.route('/user/<user_id>')
def user_investigation(user_id):
    """Per-user investigation page."""
    user = db.get_user(user_id)
    if not user:
        return render_template('base.html', page='user', error="User not found"), 404
    threat = ThreatLevelEngine.get_level(user.get("current_risk", 0))
    return render_template('user_investigation.html',
        page='user',
        user=user,
        user_threat=threat,
        user_emoji=ThreatLevelEngine.get_emoji(threat),
    )


@dashboard_bp.route('/analytics')
def analytics():
    """Attack distribution & detection trends page."""
    return render_template('analytics.html', page='analytics')


@dashboard_bp.route('/threats')
def threat_intel():
    """Threat intelligence page."""
    return render_template('threat_intel.html', page='threats')


@dashboard_bp.route('/timeline')
def timeline():
    """Attack timeline page."""
    return render_template('timeline.html', page='timeline')


# ============================================================================
# JSON API Routes (for Chart.js + live polling)
# ============================================================================

@dashboard_bp.route('/api/stats')
def api_stats():
    """Aggregate dashboard statistics."""
    stats = db.get_stats_summary()
    system_threat = ThreatLevelEngine.get_level(stats["average_risk_score"])
    stats["system_threat_level"] = system_threat
    stats["system_threat_emoji"] = ThreatLevelEngine.get_emoji(system_threat)
    return jsonify(stats)


@dashboard_bp.route('/api/events')
def api_events():
    """Recent security events."""
    limit = request.args.get('limit', 50, type=int)
    events = db.get_recent_events(min(limit, 200))
    return jsonify(events)


@dashboard_bp.route('/api/users')
def api_users():
    """All users with risk/trust data."""
    users = db.get_all_users()
    for u in users:
        u["threat_level"] = ThreatLevelEngine.get_level(u.get("current_risk", 0))
        u["api_key"] = u["api_key"][:6] + "..." if u.get("api_key") else "—"
    return jsonify(users)


@dashboard_bp.route('/api/user/<user_id>/history')
def api_user_history(user_id):
    """Per-user request history, events, and reputation."""
    user = db.get_user(user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    return jsonify({
        "user": user,
        "request_history": db.get_user_requests(user_id, limit=100),
        "security_events": db.get_user_events(user_id, limit=50),
        "reputation_history": db.get_reputation_history(user_id, limit=50),
        "campaigns": db.get_user_campaigns(user_id),
    })


@dashboard_bp.route('/api/analytics')
def api_analytics():
    """Chart data for analytics page."""
    return jsonify({
        "attack_categories": db.get_attack_category_stats(),
        "mitigation_actions": db.get_mitigation_stats(),
        "daily_stats": db.get_daily_stats(30),
        "threat_level_distribution": db.get_stats_summary()["threat_level_distribution"],
    })


@dashboard_bp.route('/api/threats')
def api_threats():
    """Threat intelligence data."""
    return jsonify({
        "top_risky_users": db.get_top_risky_users(10),
        "hourly_heatmap": db.get_hourly_attack_heatmap(),
        "campaigns": db.get_campaigns(20),
        "attack_categories": db.get_attack_category_stats(),
    })


@dashboard_bp.route('/api/campaigns')
def api_campaigns():
    """All detected campaigns."""
    campaigns = db.get_campaigns(50)
    return jsonify(campaigns)


# ============================================================================
# Console & Extraction Page Routes
# ============================================================================

@dashboard_bp.route('/console')
def console():
    """Interactive security testing console."""
    return render_template('console.html', page='console')


@dashboard_bp.route('/extraction')
def extraction():
    """Model extraction evaluation page."""
    return render_template('extraction.html', page='extraction')


@dashboard_bp.route('/api/extraction/latest', methods=['GET'])
def api_get_latest_extraction():
    """
    Fetch the latest extraction evaluation results generated by the CLI script.
    """
    import os
    import json

    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    report_path = os.path.join(project_root, "evaluation", "reports", "latest_extraction.json")

    if not os.path.exists(report_path):
        return jsonify({"error": "No evaluation report found. Please run 'python evaluate_extraction.py' in the terminal first."}), 404

    try:
        with open(report_path, "r") as f:
            data = json.load(f)
        return jsonify(data)
    except Exception as e:
        return jsonify({"error": f"Failed to load evaluation report: {str(e)}"}), 500

