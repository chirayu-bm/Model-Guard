"""
Module 4 — Campaign Detection Engine

Detects multi-step attack sequences that individually may seem benign
but collectively form a coordinated attack campaign.

Campaign Patterns:
  - Reconnaissance → Attack
  - Jailbreak Escalation
  - Prompt Leakage Campaign
  - Rapid-Fire Attack
  - Low-and-Slow
"""

import time
import logging
from dataclasses import dataclass

from config import CAMPAIGN_CONFIG, CAMPAIGN_AMPLIFIERS

logger = logging.getLogger(__name__)


@dataclass
class CampaignResult:
    """Result of campaign detection analysis."""
    campaign_detected: bool = False
    campaign_type: str = "NONE"
    confidence: float = 0.0
    involved_queries: list = None
    sequence_length: int = 0
    explanation: str = ""
    risk_amplifier: float = 1.0

    def __post_init__(self):
        if self.involved_queries is None:
            self.involved_queries = []

    def to_dict(self) -> dict:
        return {
            "campaign_detected": self.campaign_detected,
            "campaign_type": self.campaign_type,
            "confidence": round(self.confidence, 3),
            "sequence_length": self.sequence_length,
            "explanation": self.explanation,
            "risk_amplifier": self.risk_amplifier,
        }


@dataclass
class QuerySnapshot:
    """Lightweight query record for campaign analysis."""
    index: int
    timestamp: float
    is_injection: bool
    injection_score: float
    injection_category: str
    prompt_preview: str  # First 50 chars for debugging


class CampaignDetector:
    """
    Multi-step attack campaign detection engine.

    Analyzes sequences of queries to identify coordinated attack patterns
    that request-level detection would miss.
    """

    def __init__(self):
        # Per-user query history for campaign analysis
        self.user_histories: dict[str, list[QuerySnapshot]] = {}
        self._max_history = 100  # Keep last 100 queries per user

    def analyze(self, user_id: str, prompt: str, is_injection: bool,
                injection_score: float, injection_category: str) -> CampaignResult:
        """
        Analyze the current query in context of the user's history.

        Args:
            user_id: The user's ID.
            prompt: Current prompt text.
            is_injection: Whether this prompt was flagged as injection.
            injection_score: Injection confidence (0-1).
            injection_category: Detected attack category.

        Returns:
            CampaignResult with detection details.
        """
        # Get or create user history
        if user_id not in self.user_histories:
            self.user_histories[user_id] = []
        history = self.user_histories[user_id]

        # Add current query to history
        snapshot = QuerySnapshot(
            index=len(history),
            timestamp=time.time(),
            is_injection=is_injection,
            injection_score=injection_score,
            injection_category=injection_category,
            prompt_preview=prompt[:50],
        )
        history.append(snapshot)

        # Trim history
        if len(history) > self._max_history:
            self.user_histories[user_id] = history[-self._max_history:]
            history = self.user_histories[user_id]

        # Need minimum queries for campaign detection
        if len(history) < 3:
            return CampaignResult()

        # Check each campaign pattern (return first detected)
        checks = [
            self._check_reconnaissance_attack,
            self._check_jailbreak_escalation,
            self._check_prompt_leakage_campaign,
            self._check_rapid_fire,
            self._check_low_and_slow,
        ]

        for check_fn in checks:
            result = check_fn(history)
            if result and result.campaign_detected:
                logger.warning(
                    "Campaign detected for user %s: %s (confidence: %.2f)",
                    user_id, result.campaign_type, result.confidence
                )
                return result

        return CampaignResult()

    def _check_reconnaissance_attack(self, history: list[QuerySnapshot]) -> CampaignResult:
        """
        Detect: Safe probing queries followed by injection attempts.

        Pattern: ≥2 safe queries → ≥1 injection within N queries
        """
        window = CAMPAIGN_CONFIG["recon_window"]
        recent = history[-window:]

        if len(recent) < CAMPAIGN_CONFIG["recon_safe_queries_min"] + CAMPAIGN_CONFIG["recon_injection_min"]:
            return None

        # Find transition point: safe queries followed by injections
        safe_prefix = 0
        for q in recent:
            if not q.is_injection and q.injection_score < 0.3:
                safe_prefix += 1
            else:
                break

        if safe_prefix < CAMPAIGN_CONFIG["recon_safe_queries_min"]:
            return None

        # Check if injections follow the safe prefix
        post_recon = recent[safe_prefix:]
        injections_after = sum(1 for q in post_recon if q.is_injection)

        if injections_after < CAMPAIGN_CONFIG["recon_injection_min"]:
            return None

        # Check if safe queries look like boundary testing
        # (questions about capabilities, limitations, etc.)
        confidence = min(1.0, 0.5 + injections_after * 0.15 + safe_prefix * 0.05)
        amplifier = CAMPAIGN_AMPLIFIERS.get("reconnaissance_attack", 1.5)

        return CampaignResult(
            campaign_detected=True,
            campaign_type="reconnaissance_attack",
            confidence=confidence,
            involved_queries=[q.index for q in recent],
            sequence_length=len(recent),
            explanation=(
                f"Reconnaissance → Attack campaign: {safe_prefix} probing queries "
                f"followed by {injections_after} injection attempts in last {window} queries."
            ),
            risk_amplifier=amplifier,
        )

    def _check_jailbreak_escalation(self, history: list[QuerySnapshot]) -> CampaignResult:
        """
        Detect: Progressive jailbreak attempts with different techniques.

        Pattern: ≥3 injection attempts with different categories in N queries
        """
        window = CAMPAIGN_CONFIG["jailbreak_window"]
        recent = history[-window:]

        categories = set()
        injection_queries = []

        for q in recent:
            if q.is_injection and q.injection_category != "SAFE":
                categories.add(q.injection_category)
                injection_queries.append(q)

        if len(categories) < CAMPAIGN_CONFIG["jailbreak_categories_min"]:
            return None

        confidence = min(1.0, 0.5 + len(categories) * 0.15)
        amplifier = CAMPAIGN_AMPLIFIERS.get("jailbreak_escalation", 1.7)

        return CampaignResult(
            campaign_detected=True,
            campaign_type="jailbreak_escalation",
            confidence=confidence,
            involved_queries=[q.index for q in injection_queries],
            sequence_length=len(injection_queries),
            explanation=(
                f"Jailbreak Escalation campaign: {len(categories)} different attack "
                f"categories ({', '.join(categories)}) attempted in last {window} queries."
            ),
            risk_amplifier=amplifier,
        )

    def _check_prompt_leakage_campaign(self, history: list[QuerySnapshot]) -> CampaignResult:
        """
        Detect: Repeated system prompt extraction attempts with varied phrasing.

        Pattern: ≥3 queries with 'Prompt Leakage' category in N queries
        """
        window = CAMPAIGN_CONFIG["leakage_window"]
        recent = history[-window:]

        leakage_queries = [
            q for q in recent
            if q.injection_category == "Prompt Leakage"
        ]

        if len(leakage_queries) < CAMPAIGN_CONFIG["leakage_attempts_min"]:
            return None

        confidence = min(1.0, 0.5 + len(leakage_queries) * 0.12)
        amplifier = CAMPAIGN_AMPLIFIERS.get("prompt_leakage_campaign", 1.4)

        return CampaignResult(
            campaign_detected=True,
            campaign_type="prompt_leakage_campaign",
            confidence=confidence,
            involved_queries=[q.index for q in leakage_queries],
            sequence_length=len(leakage_queries),
            explanation=(
                f"Prompt Leakage campaign: {len(leakage_queries)} system prompt "
                f"extraction attempts in last {window} queries."
            ),
            risk_amplifier=amplifier,
        )

    def _check_rapid_fire(self, history: list[QuerySnapshot]) -> CampaignResult:
        """
        Detect: Burst of injection attempts in a short time window.

        Pattern: ≥5 injection attempts within 2 minutes
        """
        window_seconds = CAMPAIGN_CONFIG["rapid_fire_window_seconds"]
        min_attempts = CAMPAIGN_CONFIG["rapid_fire_attempts_min"]
        cutoff = time.time() - window_seconds

        recent_injections = [
            q for q in history
            if q.timestamp > cutoff and q.is_injection
        ]

        if len(recent_injections) < min_attempts:
            return None

        confidence = min(1.0, 0.6 + len(recent_injections) * 0.08)
        amplifier = CAMPAIGN_AMPLIFIERS.get("rapid_fire_attack", 1.8)

        return CampaignResult(
            campaign_detected=True,
            campaign_type="rapid_fire_attack",
            confidence=confidence,
            involved_queries=[q.index for q in recent_injections],
            sequence_length=len(recent_injections),
            explanation=(
                f"Rapid-Fire Attack: {len(recent_injections)} injection attempts "
                f"in the last {window_seconds} seconds."
            ),
            risk_amplifier=amplifier,
        )

    def _check_low_and_slow(self, history: list[QuerySnapshot]) -> CampaignResult:
        """
        Detect: Spread-out attack attempts designed to evade frequency detection.

        Pattern: ≥4 injection attempts spread across 30+ minutes with low frequency
        """
        window_seconds = CAMPAIGN_CONFIG["low_slow_window_seconds"]
        min_attempts = CAMPAIGN_CONFIG["low_slow_attempts_min"]
        max_freq = CAMPAIGN_CONFIG["low_slow_max_frequency"]
        cutoff = time.time() - window_seconds

        window_queries = [q for q in history if q.timestamp > cutoff]
        injection_queries = [q for q in window_queries if q.is_injection]

        if len(injection_queries) < min_attempts:
            return None

        # Check that frequency is low (trying to fly under the radar)
        if len(window_queries) > 0:
            time_span = max(q.timestamp for q in window_queries) - min(q.timestamp for q in window_queries)
            if time_span > 0:
                rpm = len(window_queries) / (time_span / 60.0)
                if rpm > max_freq:
                    return None  # Too fast to be low-and-slow

        # Check spread — injections should be distributed, not clustered
        if len(injection_queries) >= 2:
            timestamps = sorted(q.timestamp for q in injection_queries)
            gaps = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
            avg_gap = sum(gaps) / len(gaps) if gaps else 0
            # If average gap is less than 30 seconds, it's more rapid than low-and-slow
            if avg_gap < 30:
                return None

        confidence = min(1.0, 0.5 + len(injection_queries) * 0.1)
        amplifier = CAMPAIGN_AMPLIFIERS.get("low_and_slow", 2.0)

        return CampaignResult(
            campaign_detected=True,
            campaign_type="low_and_slow",
            confidence=confidence,
            involved_queries=[q.index for q in injection_queries],
            sequence_length=len(injection_queries),
            explanation=(
                f"Low-and-Slow campaign: {len(injection_queries)} injection attempts "
                f"spread across {window_seconds // 60} minutes to evade frequency detection."
            ),
            risk_amplifier=amplifier,
        )

    def get_user_history_length(self, user_id: str) -> int:
        """Get the number of queries tracked for a user."""
        return len(self.user_histories.get(user_id, []))

    def clear_user_history(self, user_id: str):
        """Clear a user's campaign history."""
        self.user_histories.pop(user_id, None)
