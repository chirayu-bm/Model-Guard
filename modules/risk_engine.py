"""
Module 5 — LLM Risk Engine

Computes a unified risk score for each request based on:
  - Behavioral metrics (frequency, similarity, behavioral threat)
  - Injection detection score
  - Campaign detection score
  - Historical reputation (inverse of trust)

Formula:
  Base Risk = W1×Frequency + W2×Similarity + W3×BehavioralThreat
            + W4×Injection + W5×Campaign + W6×History
  Final Risk = min(100, Base Risk × Campaign Amplifier)
"""

import logging
from dataclasses import dataclass

from config import RISK_WEIGHTS
from modules.threat_level import ThreatLevelEngine

logger = logging.getLogger(__name__)


@dataclass
class RiskBreakdown:
    """Detailed breakdown of risk score computation."""
    frequency: float = 0.0
    similarity: float = 0.0
    behavioral_threat: float = 0.0
    injection_score: float = 0.0
    campaign_score: float = 0.0
    history_score: float = 0.0

    base_score: float = 0.0
    campaign_amplifier: float = 1.0
    total_risk: int = 0
    threat_level: str = "LOW"

    def to_dict(self) -> dict:
        return {
            "frequency": round(self.frequency, 1),
            "similarity": round(self.similarity, 1),
            "behavioral_threat": round(self.behavioral_threat, 1),
            "injection_score": round(self.injection_score, 1),
            "campaign_score": round(self.campaign_score, 1),
            "history_score": round(self.history_score, 1),
            "base_score": round(self.base_score, 1),
            "campaign_amplifier": round(self.campaign_amplifier, 2),
            "total_risk": self.total_risk,
            "threat_level": self.threat_level,
        }


class RiskEngine:
    """
    LLM-only risk scoring engine.

    Computes a weighted risk score from behavioral analysis, injection detection,
    campaign detection, and user reputation. No extraction metrics.
    """

    def __init__(self, weights: dict = None):
        self.weights = weights or RISK_WEIGHTS
        self._validate_weights()

    def _validate_weights(self):
        """Ensure weights sum to approximately 1.0."""
        total = sum(self.weights.values())
        if abs(total - 1.0) > 0.01:
            logger.warning(
                "Risk weights sum to %.3f (expected 1.0). Normalizing.", total
            )
            for key in self.weights:
                self.weights[key] /= total

    def compute(self, frequency_score: float = 0.0,
                similarity_score: float = 0.0,
                behavioral_threat_score: float = 0.0,
                injection_confidence: float = 0.0,
                campaign_confidence: float = 0.0,
                campaign_amplifier: float = 1.0,
                trust_score: float = 70.0) -> RiskBreakdown:
        """
        Compute the unified risk score.

        All input scores should be 0-100, except:
          - injection_confidence: 0.0-1.0 (will be scaled to 0-100)
          - campaign_confidence: 0.0-1.0 (will be scaled to 0-100)
          - campaign_amplifier: 1.0-2.0 (multiplier)
          - trust_score: 0-100 (higher = more trusted)

        Returns:
            RiskBreakdown with per-factor scores and final risk.
        """
        # Scale injection and campaign confidence to 0-100
        injection_score_100 = min(100, injection_confidence * 100)
        campaign_score_100 = min(100, campaign_confidence * 100)

        # History score = inverse of trust (low trust = high risk)
        history_score = max(0, 100 - trust_score)

        # Per-factor weighted contributions
        freq_contrib = frequency_score * self.weights["frequency"]
        sim_contrib = similarity_score * self.weights["similarity"]
        threat_contrib = behavioral_threat_score * self.weights["behavioral_threat"]
        inj_contrib = injection_score_100 * self.weights["injection"]
        camp_contrib = campaign_score_100 * self.weights["campaign"]
        hist_contrib = history_score * self.weights["history"]

        # Base score (0-100)
        weighted_score = (
            freq_contrib + sim_contrib + threat_contrib +
            inj_contrib + camp_contrib + hist_contrib
        )

        # Critical signals (injection/campaign/frequency) should independently raise the risk score.
        # Similarity is removed from the max override to prevent false positives on identical short benign queries.
        base_score = max(
            weighted_score, 
            injection_score_100, 
            campaign_score_100,
            frequency_score,
            behavioral_threat_score
        )

        # Apply campaign amplifier
        final_score = min(100, base_score * campaign_amplifier)

        # Round to integer
        final_risk = max(0, min(100, round(final_score)))

        # Determine threat level
        threat_level = ThreatLevelEngine.get_level(final_risk)

        return RiskBreakdown(
            frequency=round(frequency_score, 1),
            similarity=round(similarity_score, 1),
            behavioral_threat=round(behavioral_threat_score, 1),
            injection_score=round(injection_score_100, 1),
            campaign_score=round(campaign_score_100, 1),
            history_score=round(history_score, 1),
            base_score=round(base_score, 1),
            campaign_amplifier=campaign_amplifier,
            total_risk=final_risk,
            threat_level=threat_level,
        )
