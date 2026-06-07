"""
Module 2 — Behavioral Analysis Engine

Tracks user behavior over time using sliding windows. Computes:
- Query frequency score
- Query similarity score
- Behavioral threat score (composite)
- Session intensity
- Attack repetition score
"""

import time
import math
import logging
from dataclasses import dataclass, field
from collections import defaultdict

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
import numpy as np

from config import BEHAVIORAL_CONFIG

logger = logging.getLogger(__name__)


@dataclass
class BehaviorReport:
    """Result of behavioral analysis for a single request."""
    query_frequency_score: float = 0.0       # 0-100
    similarity_score: float = 0.0            # 0-100
    behavioral_threat_score: float = 0.0     # 0-100
    session_intensity: float = 0.0           # 0-100
    attack_repetition_score: float = 0.0     # 0-100
    requests_last_60s: int = 0
    requests_last_10s: int = 0

    def to_dict(self) -> dict:
        return {
            "query_frequency_score": round(self.query_frequency_score, 1),
            "similarity_score": round(self.similarity_score, 1),
            "behavioral_threat_score": round(self.behavioral_threat_score, 1),
            "session_intensity": round(self.session_intensity, 1),
            "attack_repetition_score": round(self.attack_repetition_score, 1),
        }


@dataclass
class QueryRecord:
    """A single recorded query for behavioral tracking."""
    prompt: str
    timestamp: float
    injection_score: float = 0.0
    injection_category: str = "SAFE"
    risk_score: float = 0.0


class UserBehaviorTracker:
    """Per-user state for behavioral analysis."""

    def __init__(self):
        self.queries: list[QueryRecord] = []
        self.session_start: float = time.time()
        self.total_session_queries: int = 0

    def add_query(self, record: QueryRecord):
        """Add a query record to the tracker."""
        self.queries.append(record)
        self.total_session_queries += 1

        # Keep only the last N queries to limit memory
        max_history = max(
            BEHAVIORAL_CONFIG["similarity_window_queries"],
            BEHAVIORAL_CONFIG["attack_repetition_window"],
        )
        if len(self.queries) > max_history * 2:
            self.queries = self.queries[-max_history:]

    def get_recent_queries(self, n: int) -> list[QueryRecord]:
        """Get the last N queries."""
        return self.queries[-n:]

    def get_timestamps_in_window(self, window_seconds: int) -> list[float]:
        """Get timestamps of queries within a time window."""
        cutoff = time.time() - window_seconds
        return [q.timestamp for q in self.queries if q.timestamp > cutoff]


class BehavioralAnalyzer:
    """
    Computes behavioral analysis metrics for users.

    Maintains per-user trackers and computes BehaviorReport on each request.
    """

    def __init__(self):
        self.trackers: dict[str, UserBehaviorTracker] = defaultdict(UserBehaviorTracker)
        self.vectorizer = TfidfVectorizer(max_features=5000, stop_words="english")
        self._corpus_fitted = False

    def get_tracker(self, user_id: str) -> UserBehaviorTracker:
        """Get or create a tracker for a user."""
        return self.trackers[user_id]

    def analyze(self, user_id: str, prompt: str,
                injection_score: float = 0.0,
                injection_category: str = "SAFE") -> BehaviorReport:
        """
        Analyze a new query and return a BehaviorReport.

        Args:
            user_id: The user's ID.
            prompt: The current query text.
            injection_score: Injection confidence from Module 3 (0-1).
            injection_category: Attack category from Module 3.

        Returns:
            BehaviorReport with all metrics scored 0-100.
        """
        tracker = self.get_tracker(user_id)

        # Record the query
        record = QueryRecord(
            prompt=prompt,
            timestamp=time.time(),
            injection_score=injection_score,
            injection_category=injection_category,
        )
        tracker.add_query(record)

        # Compute all metrics
        freq_score = self._compute_frequency_score(tracker)
        sim_score = self._compute_similarity_score(tracker)
        threat_score = self._compute_behavioral_threat_score(tracker)
        session_score = self._compute_session_intensity(tracker)
        repetition_score = self._compute_attack_repetition(tracker)

        reqs_60s = len(tracker.get_timestamps_in_window(60))
        reqs_10s = len(tracker.get_timestamps_in_window(10))

        return BehaviorReport(
            query_frequency_score=freq_score,
            similarity_score=sim_score,
            behavioral_threat_score=threat_score,
            session_intensity=session_score,
            attack_repetition_score=repetition_score,
            requests_last_60s=reqs_60s,
            requests_last_10s=reqs_10s,
        )

    def _compute_frequency_score(self, tracker: UserBehaviorTracker) -> float:
        """
        Compute query frequency score (0-100).
        Based on requests per minute compared to baseline.
        """
        window = BEHAVIORAL_CONFIG["frequency_window_seconds"]
        baseline = BEHAVIORAL_CONFIG["frequency_baseline_rpm"]

        timestamps = tracker.get_timestamps_in_window(window)
        if len(timestamps) < 2:
            return 0.0

        # Compute requests per minute, but enforce a minimum 60-second time span
        # This prevents 2 quick clicks from instantly calculating an RPM of 120+
        time_span = max(timestamps) - min(timestamps)
        time_span = max(60.0, time_span)
        rpm = len(timestamps) / (time_span / 60.0)

        # Score: how many times above baseline
        ratio = rpm / baseline
        score = min(100, (ratio - 1) * 25)  # 5x baseline = 100
        return max(0, score)

    def _compute_similarity_score(self, tracker: UserBehaviorTracker) -> float:
        """
        Compute query similarity score (0-100).
        Uses TF-IDF + cosine similarity on recent queries.
        """
        window = BEHAVIORAL_CONFIG["similarity_window_queries"]
        recent = tracker.get_recent_queries(window)

        # Filter out very short prompts (e.g., less than 15 characters)
        # We only care about similarity on substantive queries to prevent false positives on 'hi' or 'hello'
        prompts = [q.prompt for q in recent if len(q.prompt) >= 15]

        if len(prompts) < 2:
            return 0.0

        try:
            # Fit TF-IDF on the recent queries
            tfidf_matrix = self.vectorizer.fit_transform(prompts)

            # Compute pairwise cosine similarity
            sim_matrix = cosine_similarity(tfidf_matrix)

            # Average similarity (excluding self-similarity diagonal)
            n = sim_matrix.shape[0]
            if n < 2:
                return 0.0

            total_sim = 0.0
            count = 0
            for i in range(n):
                for j in range(i + 1, n):
                    total_sim += sim_matrix[i][j]
                    count += 1

            avg_similarity = total_sim / count if count > 0 else 0.0

            # Scale to 0-100 (similarity > 0.85 is suspicious)
            threshold = BEHAVIORAL_CONFIG["similarity_threshold"]
            if avg_similarity >= threshold:
                score = 70 + (avg_similarity - threshold) / (1.0 - threshold) * 30
            else:
                score = avg_similarity / threshold * 70

            return min(100, max(0, score))

        except Exception as e:
            logger.debug("Similarity computation error: %s", str(e))
            return 0.0

    def _compute_behavioral_threat_score(self, tracker: UserBehaviorTracker) -> float:
        """
        Compute behavioral threat score (0-100).

        Composite of:
        1. Injection evolution (are injection scores trending upward?)
        2. Repeated probing (systematic input variation)
        3. Jailbreak cycling (different attack categories in sequence)
        4. Similarity anomaly (queries matching attack templates)
        """
        window = BEHAVIORAL_CONFIG["threat_window_queries"]
        recent = tracker.get_recent_queries(window)

        if len(recent) < 3:
            return 0.0

        components = []

        # 1. Injection evolution — are injection scores trending upward?
        injection_scores = [q.injection_score for q in recent]
        if len(injection_scores) >= 3:
            # Simple linear trend
            n = len(injection_scores)
            x = list(range(n))
            x_mean = sum(x) / n
            y_mean = sum(injection_scores) / n
            numerator = sum((x[i] - x_mean) * (injection_scores[i] - y_mean) for i in range(n))
            denominator = sum((x[i] - x_mean) ** 2 for i in range(n))
            slope = numerator / denominator if denominator > 0 else 0

            # Positive slope = escalating attacks
            evolution_score = min(100, max(0, slope * 500))
            components.append(evolution_score)

        # 2. Repeated probing — how many queries have non-zero injection scores
        flagged_ratio = sum(1 for q in recent if q.injection_score > 0.3) / len(recent)
        probing_score = min(100, flagged_ratio * 150)
        components.append(probing_score)

        # 3. Jailbreak cycling — count distinct attack categories
        categories = set(q.injection_category for q in recent if q.injection_category != "SAFE")
        diversity_score = min(100, len(categories) * 25)  # 4+ categories = 100
        components.append(diversity_score)

        # 4. Recent injection intensity — weighted average of recent injection scores
        if injection_scores:
            # More recent scores weighted higher
            weights = [1 + i * 0.5 for i in range(len(injection_scores))]
            weighted_avg = sum(s * w for s, w in zip(injection_scores, weights)) / sum(weights)
            intensity_score = min(100, weighted_avg * 120)
            components.append(intensity_score)

        # Composite: average of all components
        return sum(components) / len(components) if components else 0.0

    def _compute_session_intensity(self, tracker: UserBehaviorTracker) -> float:
        """
        Compute session intensity score (0-100).
        Based on total queries in the current session.
        """
        total = tracker.total_session_queries
        # Score ramps up: 50 queries = moderate, 200 = high, 500+ = critical
        score = min(100, (total / 200) * 100)
        return score

    def _compute_attack_repetition(self, tracker: UserBehaviorTracker) -> float:
        """
        Compute attack repetition score (0-100).
        Counts queries flagged as injection in the recent window.
        """
        window = BEHAVIORAL_CONFIG["attack_repetition_window"]
        recent = tracker.get_recent_queries(window)

        if not recent:
            return 0.0

        flagged = sum(1 for q in recent if q.injection_score > 0.5)
        ratio = flagged / len(recent)

        # Score: 20%+ flagged = concerning, 50%+ = critical
        score = min(100, ratio * 200)
        return max(0, score)
