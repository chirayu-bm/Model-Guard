"""
Module 6 — Threat Level Engine

Single source of truth for mapping risk scores to threat levels.
Used everywhere: API responses, dashboard, logs, reports, mitigation decisions.
"""

from config import THREAT_LEVELS


class ThreatLevelEngine:
    """Determines threat level from risk score. Used by all modules."""

    LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    @staticmethod
    def get_level(risk_score: float) -> str:
        """Map a 0-100 risk score to a threat level string."""
        score = max(0, min(100, risk_score))
        for level_name, thresholds in THREAT_LEVELS.items():
            if thresholds["min"] <= score <= thresholds["max"]:
                return level_name
        return "CRITICAL"

    @staticmethod
    def get_color(level: str) -> str:
        """Get the hex color for a threat level."""
        return THREAT_LEVELS.get(level, THREAT_LEVELS["CRITICAL"])["color"]

    @staticmethod
    def get_emoji(level: str) -> str:
        """Get the emoji indicator for a threat level."""
        return THREAT_LEVELS.get(level, THREAT_LEVELS["CRITICAL"])["emoji"]

    @staticmethod
    def get_description(level: str) -> str:
        """Get a human-readable description for a threat level."""
        descriptions = {
            "LOW":      "Normal activity — no threats detected",
            "MEDIUM":   "Suspicious patterns — monitoring closely",
            "HIGH":     "Active threat detected — defensive measures engaged",
            "CRITICAL": "Severe threat — access suspended",
        }
        return descriptions.get(level, "Unknown threat level")

    @staticmethod
    def get_thresholds(level: str) -> dict:
        """Get min/max thresholds for a threat level."""
        return THREAT_LEVELS.get(level, THREAT_LEVELS["CRITICAL"])

    @staticmethod
    def get_all_levels() -> list:
        """Return all threat levels in order of severity."""
        return [
            {
                "level": level,
                "color": THREAT_LEVELS[level]["color"],
                "emoji": THREAT_LEVELS[level]["emoji"],
                "min": THREAT_LEVELS[level]["min"],
                "max": THREAT_LEVELS[level]["max"],
                "description": ThreatLevelEngine.get_description(level),
            }
            for level in ThreatLevelEngine.LEVELS
        ]

    @staticmethod
    def severity_value(level: str) -> int:
        """Return numeric severity (0-3) for comparison/sorting."""
        mapping = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        return mapping.get(level, 3)

    @staticmethod
    def is_at_least(level: str, minimum: str) -> bool:
        """Check if a threat level is at or above a minimum severity."""
        return ThreatLevelEngine.severity_value(level) >= ThreatLevelEngine.severity_value(minimum)
