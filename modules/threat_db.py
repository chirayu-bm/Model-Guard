"""
Module 10 — Threat Intelligence Database

SQLite operations for all Model Guard data: users, request logs, security events,
attack campaigns, reputation changes, daily stats, and generated reports.
"""

import sqlite3
import json
import time
import logging
import uuid
from contextlib import contextmanager

from config import DATABASE_PATH, REPUTATION_CONFIG

logger = logging.getLogger(__name__)


class ThreatDatabase:
    """Thread-safe SQLite database for Model Guard threat intelligence."""

    def __init__(self, db_path=None):
        self.db_path = db_path or DATABASE_PATH

    @contextmanager
    def get_connection(self):
        """Context manager for database connections."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # =========================================================================
    # User Operations
    # =========================================================================

    def create_user(self, user_id: str, api_key: str) -> dict:
        """Create a new user with default trust score."""
        now = time.time()
        trust = REPUTATION_CONFIG["initial_trust_score"]
        with self.get_connection() as conn:
            conn.execute(
                """INSERT INTO users (user_id, api_key, created_at, trust_score)
                   VALUES (?, ?, ?, ?)""",
                (user_id, api_key, now, trust)
            )
        # Return user data (committed above, safe to read now)
        return self.get_user(user_id)

    def get_user(self, user_id: str) -> dict:
        """Get user by user_id."""
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_api_key(self, api_key: str) -> dict:
        """Get user by API key."""
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE api_key = ?", (api_key,)
            ).fetchone()
            return dict(row) if row else None

    def get_all_users(self) -> list:
        """Get all users."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM users ORDER BY current_risk DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def update_user(self, user_id: str, **kwargs) -> None:
        """Update user fields."""
        if not kwargs:
            return
        fields = ", ".join(f"{k} = ?" for k in kwargs)
        values = list(kwargs.values()) + [user_id]
        with self.get_connection() as conn:
            conn.execute(f"UPDATE users SET {fields} WHERE user_id = ?", values)

    def increment_user_requests(self, user_id: str, blocked: bool = False) -> None:
        """Increment user request counters."""
        with self.get_connection() as conn:
            if blocked:
                conn.execute(
                    "UPDATE users SET total_requests = total_requests + 1, "
                    "total_blocked = total_blocked + 1 WHERE user_id = ?",
                    (user_id,)
                )
            else:
                conn.execute(
                    "UPDATE users SET total_requests = total_requests + 1 WHERE user_id = ?",
                    (user_id,)
                )

    # =========================================================================
    # Request Log Operations
    # =========================================================================

    def log_request(self, user_id: str, prompt: str, risk_score: float,
                    threat_level: str, injection_score: float = None,
                    injection_category: str = None, campaign_id: str = None,
                    action_taken: str = "ALLOWED", risk_breakdown: dict = None,
                    response_time_ms: float = None) -> int:
        """Log an API request."""
        with self.get_connection() as conn:
            cursor = conn.execute(
                """INSERT INTO request_log
                   (user_id, timestamp, prompt, risk_score, threat_level,
                    injection_score, injection_category, campaign_id,
                    action_taken, risk_breakdown, response_time_ms)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (user_id, time.time(), prompt, risk_score, threat_level,
                 injection_score, injection_category, campaign_id,
                 action_taken, json.dumps(risk_breakdown) if risk_breakdown else None,
                 response_time_ms)
            )
            return cursor.lastrowid

    def get_recent_requests(self, limit: int = 50) -> list:
        """Get most recent requests across all users."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM request_log ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                if d.get("risk_breakdown"):
                    d["risk_breakdown"] = json.loads(d["risk_breakdown"])
                result.append(d)
            return result

    def get_user_requests(self, user_id: str, limit: int = 100) -> list:
        """Get requests for a specific user."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM request_log WHERE user_id = ? ORDER BY timestamp DESC LIMIT ?",
                (user_id, limit)
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                if d.get("risk_breakdown"):
                    d["risk_breakdown"] = json.loads(d["risk_breakdown"])
                result.append(d)
            return result

    def get_user_recent_prompts(self, user_id: str, limit: int = 20) -> list:
        """Get recent prompts for a user (for behavioral analysis)."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT prompt, timestamp, risk_score, injection_score, injection_category "
                "FROM request_log WHERE user_id = ? ORDER BY timestamp DESC LIMIT ?",
                (user_id, limit)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_user_request_timestamps(self, user_id: str, window_seconds: int = 300) -> list:
        """Get request timestamps within a time window (for frequency analysis)."""
        cutoff = time.time() - window_seconds
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT timestamp FROM request_log WHERE user_id = ? AND timestamp > ? "
                "ORDER BY timestamp DESC",
                (user_id, cutoff)
            ).fetchall()
            return [r["timestamp"] for r in rows]

    # =========================================================================
    # Security Events Operations
    # =========================================================================

    def log_security_event(self, user_id: str, event_type: str, severity: str,
                           threat_level: str, attack_category: str = None,
                           campaign_type: str = None, details: dict = None,
                           risk_score: float = None) -> int:
        """Log a security event."""
        with self.get_connection() as conn:
            cursor = conn.execute(
                """INSERT INTO security_events
                   (user_id, timestamp, event_type, severity, threat_level,
                    attack_category, campaign_type, details, risk_score)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (user_id, time.time(), event_type, severity, threat_level,
                 attack_category, campaign_type,
                 json.dumps(details) if details else None, risk_score)
            )
            return cursor.lastrowid

    def get_recent_events(self, limit: int = 50) -> list:
        """Get most recent security events."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                if d.get("details"):
                    try:
                        d["details"] = json.loads(d["details"])
                    except (json.JSONDecodeError, TypeError):
                        pass
                result.append(d)
            return result

    def get_user_events(self, user_id: str, limit: int = 50) -> list:
        """Get security events for a specific user."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events WHERE user_id = ? "
                "ORDER BY timestamp DESC LIMIT ?",
                (user_id, limit)
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                if d.get("details"):
                    try:
                        d["details"] = json.loads(d["details"])
                    except (json.JSONDecodeError, TypeError):
                        pass
                result.append(d)
            return result

    def get_user_injection_count(self, user_id: str, window_queries: int = 50) -> int:
        """Count injection events for a user in recent window."""
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) as cnt FROM security_events "
                "WHERE user_id = ? AND event_type = 'injection_detected' "
                "ORDER BY timestamp DESC LIMIT ?",
                (user_id, window_queries)
            ).fetchone()
            return row["cnt"] if row else 0

    def mark_false_positive(self, event_id: int) -> bool:
        """Mark a security event as a false positive."""
        with self.get_connection() as conn:
            cursor = conn.execute(
                "UPDATE security_events SET is_false_positive = 1 WHERE id = ?",
                (event_id,)
            )
            return cursor.rowcount > 0

    # =========================================================================
    # Campaign Operations
    # =========================================================================

    def log_campaign(self, user_id: str, campaign_type: str,
                     involved_request_ids: list, confidence: float,
                     risk_amplifier: float, first_query_at: float,
                     last_query_at: float) -> str:
        """Log a detected attack campaign."""
        campaign_id = str(uuid.uuid4())[:8]
        with self.get_connection() as conn:
            conn.execute(
                """INSERT INTO attack_campaigns
                   (id, user_id, campaign_type, detected_at, first_query_at,
                    last_query_at, involved_request_ids, sequence_length,
                    confidence, risk_amplifier)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (campaign_id, user_id, campaign_type, time.time(),
                 first_query_at, last_query_at,
                 json.dumps(involved_request_ids), len(involved_request_ids),
                 confidence, risk_amplifier)
            )
            return campaign_id

    def get_campaigns(self, limit: int = 50) -> list:
        """Get recent campaigns."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM attack_campaigns ORDER BY detected_at DESC LIMIT ?",
                (limit,)
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                if d.get("involved_request_ids"):
                    d["involved_request_ids"] = json.loads(d["involved_request_ids"])
                result.append(d)
            return result

    def get_user_campaigns(self, user_id: str) -> list:
        """Get campaigns for a specific user."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM attack_campaigns WHERE user_id = ? "
                "ORDER BY detected_at DESC",
                (user_id,)
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                if d.get("involved_request_ids"):
                    d["involved_request_ids"] = json.loads(d["involved_request_ids"])
                result.append(d)
            return result

    # =========================================================================
    # Reputation Log Operations
    # =========================================================================

    def log_reputation_change(self, user_id: str, old_score: float,
                              new_score: float, reason: str) -> None:
        """Log a reputation/trust score change."""
        with self.get_connection() as conn:
            conn.execute(
                """INSERT INTO reputation_log
                   (user_id, timestamp, old_score, new_score, reason)
                   VALUES (?, ?, ?, ?, ?)""",
                (user_id, time.time(), old_score, new_score, reason)
            )

    def get_reputation_history(self, user_id: str, limit: int = 50) -> list:
        """Get reputation change history for a user."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM reputation_log WHERE user_id = ? "
                "ORDER BY timestamp DESC LIMIT ?",
                (user_id, limit)
            ).fetchall()
            return [dict(r) for r in rows]

    # =========================================================================
    # Daily Stats Operations
    # =========================================================================

    def update_daily_stats(self, injection_attempt: bool = False,
                           campaign_detected: bool = False,
                           blocked: bool = False,
                           risk_score: float = 0.0,
                           user_id: str = None) -> None:
        """Update daily aggregate statistics."""
        from datetime import date
        today = date.today().isoformat()

        with self.get_connection() as conn:
            # Upsert daily stats
            existing = conn.execute(
                "SELECT * FROM daily_stats WHERE date = ?", (today,)
            ).fetchone()

            if existing:
                conn.execute(
                    """UPDATE daily_stats SET
                       total_requests = total_requests + 1,
                       total_blocked = total_blocked + ?,
                       injection_attempts = injection_attempts + ?,
                       campaigns_detected = campaigns_detected + ?,
                       avg_risk_score = (avg_risk_score * total_requests + ?) / (total_requests + 1)
                       WHERE date = ?""",
                    (1 if blocked else 0,
                     1 if injection_attempt else 0,
                     1 if campaign_detected else 0,
                     risk_score, today)
                )
            else:
                conn.execute(
                    """INSERT INTO daily_stats
                       (date, total_requests, total_blocked, injection_attempts,
                        campaigns_detected, unique_users, avg_risk_score)
                       VALUES (?, 1, ?, ?, ?, 0, ?)""",
                    (today, 1 if blocked else 0,
                     1 if injection_attempt else 0,
                     1 if campaign_detected else 0,
                     risk_score)
                )

    def get_daily_stats(self, days: int = 30) -> list:
        """Get daily stats for the last N days."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM daily_stats ORDER BY date DESC LIMIT ?",
                (days,)
            ).fetchall()
            return [dict(r) for r in rows]

    # =========================================================================
    # Report Operations
    # =========================================================================

    def log_report(self, filename: str, report_type: str,
                   file_path: str, parameters: dict = None) -> int:
        """Log a generated report."""
        with self.get_connection() as conn:
            cursor = conn.execute(
                """INSERT INTO reports
                   (filename, generated_at, report_type, parameters, file_path)
                   VALUES (?, ?, ?, ?, ?)""",
                (filename, time.time(), report_type,
                 json.dumps(parameters) if parameters else None, file_path)
            )
            return cursor.lastrowid

    def get_reports(self, limit: int = 20) -> list:
        """Get generated reports."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM reports ORDER BY generated_at DESC LIMIT ?",
                (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    # =========================================================================
    # Aggregate / Analytics Queries
    # =========================================================================

    def get_stats_summary(self) -> dict:
        """Get aggregate statistics for the dashboard overview."""
        with self.get_connection() as conn:
            total_requests = conn.execute(
                "SELECT COUNT(*) as cnt FROM request_log"
            ).fetchone()["cnt"]

            active_users = conn.execute(
                "SELECT COUNT(*) as cnt FROM users WHERE status = 'active'"
            ).fetchone()["cnt"]

            total_users = conn.execute(
                "SELECT COUNT(*) as cnt FROM users"
            ).fetchone()["cnt"]

            security_events = conn.execute(
                "SELECT COUNT(*) as cnt FROM security_events"
            ).fetchone()["cnt"]

            campaigns_detected = conn.execute(
                "SELECT COUNT(*) as cnt FROM attack_campaigns"
            ).fetchone()["cnt"]

            total_blocked = conn.execute(
                "SELECT COUNT(*) as cnt FROM request_log WHERE action_taken IN ('BLOCKED', 'RATE_LIMITED')"
            ).fetchone()["cnt"]

            # Threat level distribution
            level_dist = {}
            for level in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
                count = conn.execute(
                    "SELECT COUNT(*) as cnt FROM request_log WHERE threat_level = ?",
                    (level,)
                ).fetchone()["cnt"]
                level_dist[level] = count

            # Attack category distribution
            attack_cats = conn.execute(
                "SELECT attack_category, COUNT(*) as cnt FROM security_events "
                "WHERE attack_category IS NOT NULL "
                "GROUP BY attack_category ORDER BY cnt DESC"
            ).fetchall()

            # Average risk score
            avg_risk = conn.execute(
                "SELECT AVG(risk_score) as avg FROM request_log WHERE risk_score IS NOT NULL"
            ).fetchone()["avg"] or 0.0

            return {
                "total_requests": total_requests,
                "active_users": active_users,
                "total_users": total_users,
                "security_events": security_events,
                "campaigns_detected": campaigns_detected,
                "total_blocked": total_blocked,
                "threat_level_distribution": level_dist,
                "attack_categories": {r["attack_category"]: r["cnt"] for r in attack_cats},
                "average_risk_score": round(avg_risk, 1),
            }

    def get_top_risky_users(self, limit: int = 10) -> list:
        """Get users with the highest risk scores."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM users ORDER BY current_risk DESC LIMIT ?",
                (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_attack_category_stats(self) -> dict:
        """Get attack category distribution."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT attack_category, COUNT(*) as count FROM security_events "
                "WHERE attack_category IS NOT NULL AND is_false_positive = 0 "
                "GROUP BY attack_category ORDER BY count DESC"
            ).fetchall()
            return {r["attack_category"]: r["count"] for r in rows}

    def get_mitigation_stats(self) -> dict:
        """Get mitigation action distribution."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT action_taken, COUNT(*) as count FROM request_log "
                "GROUP BY action_taken ORDER BY count DESC"
            ).fetchall()
            return {r["action_taken"]: r["count"] for r in rows}

    def get_hourly_attack_heatmap(self) -> dict:
        """Get attack count by hour of day."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT CAST(strftime('%H', timestamp, 'unixepoch') AS INTEGER) as hour, "
                "COUNT(*) as count FROM security_events "
                "GROUP BY hour ORDER BY hour"
            ).fetchall()
            heatmap = {h: 0 for h in range(24)}
            for r in rows:
                heatmap[r["hour"]] = r["count"]
            return heatmap

    def get_user_high_risk_count(self, user_id: str, window_seconds: int = 600) -> int:
        """Count how many HIGH+ threat events a user had within a time window."""
        cutoff = time.time() - window_seconds
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) as cnt FROM request_log "
                "WHERE user_id = ? AND timestamp > ? AND threat_level IN ('HIGH', 'CRITICAL')",
                (user_id, cutoff)
            ).fetchone()
            return row["cnt"] if row else 0
