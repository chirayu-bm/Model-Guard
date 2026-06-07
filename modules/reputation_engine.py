"""
Module 7 — User Reputation Engine

Maintains long-term trust information for each user.
Trust score (0-100) influences risk calculations.

Higher trust = lower risk contribution.
Clean interactions increase trust, incidents decrease it.
"""

import logging

from config import REPUTATION_CONFIG
from modules.threat_db import ThreatDatabase

logger = logging.getLogger(__name__)


class ReputationEngine:
    """
    Manages user trust/reputation scores.

    Trust Score (0-100):
      - Starts at 70 for new users
      - Clean interactions: +0.5 per request (capped at 100)
      - Injection detected: -10
      - Campaign detected: -20
      - Rate limited: -5
      - Suspended: -25
      - Repeated attacks: -15
      - False positive cleared: +8
    """

    def __init__(self, db: ThreatDatabase):
        self.db = db
        self.config = REPUTATION_CONFIG

    def get_trust_score(self, user_id: str) -> float:
        """Get the current trust score for a user."""
        user = self.db.get_user(user_id)
        if not user:
            return self.config["initial_trust_score"]
        return user.get("trust_score", self.config["initial_trust_score"])

    def record_clean_interaction(self, user_id: str) -> float:
        """Record a clean (non-flagged) interaction. Returns new trust score."""
        current = self.get_trust_score(user_id)
        bonus = self.config["clean_interaction_bonus"]
        new_score = min(self.config["max_trust_score"], current + bonus)

        if new_score != current:
            self._update_trust(user_id, current, new_score, "Clean interaction")

        return new_score

    def record_incident(self, user_id: str, severity: str) -> float:
        """
        Record a security incident. Returns new trust score.

        Args:
            severity: One of 'injection', 'campaign', 'rate_limit',
                     'suspension', 'repeated_attacks'
        """
        current = self.get_trust_score(user_id)

        penalty_map = {
            "injection": self.config["injection_penalty"],
            "campaign": self.config["campaign_penalty"],
            "rate_limit": self.config["rate_limit_penalty"],
            "suspension": self.config["suspension_penalty"],
            "repeated_attacks": self.config["repeated_attacks_penalty"],
        }

        penalty = penalty_map.get(severity, -5)
        new_score = max(self.config["min_trust_score"], current + penalty)

        reason = f"Security incident: {severity} (penalty: {penalty})"
        self._update_trust(user_id, current, new_score, reason)

        logger.info(
            "Trust score updated for %s: %.1f → %.1f (%s)",
            user_id, current, new_score, reason
        )

        return new_score

    def record_campaign(self, user_id: str, campaign_type: str) -> float:
        """Record a detected campaign. Returns new trust score."""
        current = self.get_trust_score(user_id)
        penalty = self.config["campaign_penalty"]
        new_score = max(self.config["min_trust_score"], current + penalty)

        reason = f"Campaign detected: {campaign_type} (penalty: {penalty})"
        self._update_trust(user_id, current, new_score, reason)

        return new_score

    def mark_false_positive(self, user_id: str, event_id: int) -> float:
        """
        Mark an event as false positive and restore trust.
        Returns new trust score.
        """
        # Mark the event
        self.db.mark_false_positive(event_id)

        current = self.get_trust_score(user_id)
        recovery = self.config["false_positive_recovery"]
        new_score = min(self.config["max_trust_score"], current + recovery)

        reason = f"False positive cleared (event #{event_id}, recovery: +{recovery})"
        self._update_trust(user_id, current, new_score, reason)

        logger.info(
            "False positive cleared for %s: trust %.1f → %.1f",
            user_id, current, new_score
        )

        return new_score

    def get_reputation_history(self, user_id: str, limit: int = 50) -> list:
        """Get reputation change history for a user."""
        return self.db.get_reputation_history(user_id, limit)

    def _update_trust(self, user_id: str, old_score: float,
                      new_score: float, reason: str):
        """Update trust score in database and log the change."""
        self.db.update_user(user_id, trust_score=new_score)
        self.db.log_reputation_change(user_id, old_score, new_score, reason)
