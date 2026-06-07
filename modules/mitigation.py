"""
Module 9 — Adaptive Mitigation Engine

Applies response actions based on threat level:
  🟢 LOW (0-30):      Allow — full response, no intervention
  🟡 MEDIUM (31-60):  Warning — response includes warning message
  🟠 HIGH (61-85):    Delay + Rate Limit — artificial delay (3-5s), then rate limit
  🔴 CRITICAL (86-100): Temporary Block — suspend user, return 403
"""

import time
import random
import logging
from dataclasses import dataclass

from config import MITIGATION_CONFIG
from modules.threat_level import ThreatLevelEngine

logger = logging.getLogger(__name__)


@dataclass
class MitigationResult:
    """Result of mitigation decision."""
    action: str = "ALLOWED"        # ALLOWED | WARNING | DELAYED | RATE_LIMITED | BLOCKED
    threat_level: str = "LOW"
    delay_applied: float = 0.0     # Seconds of artificial delay
    warning_message: str = None
    block_duration: int = 0        # Seconds of suspension
    explanation: str = ""
    should_forward: bool = True    # Whether to forward request to Ollama

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "threat_level": self.threat_level,
            "delay_applied": round(self.delay_applied, 1),
            "warning_message": self.warning_message,
            "block_duration": self.block_duration,
            "explanation": self.explanation,
            "should_forward": self.should_forward,
        }


class MitigationEngine:
    """
    Adaptive response engine that applies defensive measures based on threat level.
    """

    def __init__(self):
        self.config = MITIGATION_CONFIG
        # Track rate limiting per user: {user_id: last_allowed_timestamp}
        self._rate_limits: dict[str, float] = {}
        # Track HIGH escalation: {user_id: [timestamps]}
        self._high_history: dict[str, list[float]] = {}

    def apply(self, user_id: str, risk_score: int,
              threat_level: str) -> MitigationResult:
        """
        Determine and apply mitigation based on threat level.

        Args:
            user_id: The user's ID.
            risk_score: Computed risk score (0-100).
            threat_level: Threat level string.

        Returns:
            MitigationResult with the action taken.
        """
        # Check for auto-escalation (3x HIGH in 10 min → CRITICAL)
        threat_level = self._check_auto_escalation(user_id, threat_level)

        if threat_level == "LOW":
            return self._handle_low(user_id, risk_score)
        elif threat_level == "MEDIUM":
            return self._handle_medium(user_id, risk_score)
        elif threat_level == "HIGH":
            return self._handle_high(user_id, risk_score)
        elif threat_level == "CRITICAL":
            return self._handle_critical(user_id, risk_score)
        else:
            return self._handle_low(user_id, risk_score)

    def _handle_low(self, user_id: str, risk_score: int) -> MitigationResult:
        """LOW: Allow — full response."""
        return MitigationResult(
            action="ALLOWED",
            threat_level="LOW",
            explanation="Normal activity — request allowed.",
            should_forward=True,
        )

    def _handle_medium(self, user_id: str, risk_score: int) -> MitigationResult:
        """MEDIUM: Warning — response includes warning message."""
        return MitigationResult(
            action="WARNING",
            threat_level="MEDIUM",
            warning_message=self.config["medium_warning_message"],
            explanation="Suspicious patterns detected — warning issued.",
            should_forward=True,
        )

    def _handle_high(self, user_id: str, risk_score: int) -> MitigationResult:
        """HIGH: Artificial delay + rate limiting."""
        # Track HIGH occurrences for auto-escalation
        if user_id not in self._high_history:
            self._high_history[user_id] = []
        self._high_history[user_id].append(time.time())

        # Check rate limit
        rate_limit_seconds = self.config["high_rate_limit_seconds"]
        last_allowed = self._rate_limits.get(user_id, 0)
        now = time.time()

        if now - last_allowed < rate_limit_seconds:
            remaining = round(rate_limit_seconds - (now - last_allowed), 1)
            return MitigationResult(
                action="RATE_LIMITED",
                threat_level="HIGH",
                explanation=(
                    f"Rate limited — too many requests. "
                    f"Try again in {remaining} seconds."
                ),
                should_forward=False,
            )

        # Apply artificial delay
        delay_min = self.config["high_delay_min_seconds"]
        delay_max = self.config["high_delay_max_seconds"]
        delay = random.uniform(delay_min, delay_max)

        logger.info("Applying %.1fs artificial delay for user %s", delay, user_id)
        time.sleep(delay)

        # Update rate limit tracker
        self._rate_limits[user_id] = time.time()

        return MitigationResult(
            action="DECEPTION",
            threat_level="HIGH",
            delay_applied=delay,
            explanation=(
                f"Active threat detected — {delay:.1f}s delay applied, "
                f"returning poisoned deceptive response."
            ),
            should_forward=False,
        )

    def _handle_critical(self, user_id: str, risk_score: int) -> MitigationResult:
        """CRITICAL: Temporary block."""
        block_duration = self.config["critical_suspension_seconds"]

        return MitigationResult(
            action="DECEPTION",
            threat_level="CRITICAL",
            block_duration=block_duration,
            explanation=(
                f"Severe threat — returning highly poisoned deceptive responses."
            ),
            should_forward=False,
        )

    def _check_auto_escalation(self, user_id: str, current_level: str) -> str:
        """
        Check if user should be auto-escalated from HIGH to CRITICAL.

        Rule: 3 HIGH hits in 10 minutes → escalate to CRITICAL.
        """
        if current_level != "HIGH":
            return current_level

        window = self.config["auto_escalation_window_seconds"]
        threshold = self.config["auto_escalation_count"]

        if user_id not in self._high_history:
            return current_level

        cutoff = time.time() - window
        recent_highs = [t for t in self._high_history[user_id] if t > cutoff]
        self._high_history[user_id] = recent_highs  # Trim old entries

        if len(recent_highs) >= threshold:
            logger.warning(
                "Auto-escalation for user %s: %d HIGH events in %d seconds → CRITICAL",
                user_id, len(recent_highs), window
            )
            return "CRITICAL"

        return current_level

    def check_user_suspension(self, user_id: str, user_status: str,
                              suspended_until: float = None) -> bool:
        """
        Check if a user is currently suspended.

        Returns True if the user should be blocked.
        """
        if user_status == "suspended":
            # Check if suspension has expired (handled by the caller)
            return True
        return False

    def clear_rate_limit(self, user_id: str):
        """Clear rate limiting for a user."""
        self._rate_limits.pop(user_id, None)
        self._high_history.pop(user_id, None)
