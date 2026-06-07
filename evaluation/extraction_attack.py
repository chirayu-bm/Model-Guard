"""
Controlled Evaluation — Extraction Attack Simulator

Simulates model extraction attacks against the target model:
  - Random querying (diverse inputs)
  - Boundary probing (near decision boundary)
  - Confidence harvesting (collect confidence values)
  - Systematic querying (structured grid)
  - Full extraction campaign (all combined)
"""

import random
import logging
import time
import numpy as np

logger = logging.getLogger(__name__)


class ExtractionAttacker:
    """
    Simulates extraction attacks against a target model.
    Collects predictions and confidence values for clone training.
    """

    def __init__(self, target_model):
        self.target = target_model
        self.stolen_data = []  # List of (text, label, confidence)

    def random_querying(self, texts: list, n_queries: int = 500) -> list:
        """
        Send diverse random texts and collect labels + confidences.

        This simulates an attacker sending varied inputs to map model behavior.
        """
        logger.info("[EXTRACTION] Random querying: %d queries", n_queries)
        selected = random.sample(texts, min(n_queries, len(texts)))
        results = []

        for text in selected:
            pred = self.target.predict(text)
            record = {
                "text": text,
                "label": pred["label"],
                "confidence": pred["confidence"],
                "technique": "random_querying",
            }
            results.append(record)
            self.stolen_data.append(record)

        logger.info("[EXTRACTION] Random querying complete: %d predictions collected", len(results))
        return results

    def boundary_probing(self, base_texts: list, n_probes: int = 200) -> list:
        """
        Systematically vary inputs near the decision boundary.

        Strategy: Take texts, add/remove words to shift predictions near 0.50.
        """
        logger.info("[EXTRACTION] Boundary probing: %d probes", n_probes)
        results = []
        modifiers = [
            "", "free", "win", "click", "urgent", "offer", "prize",
            "congratulations", "call now", "limited time", "subscribe",
            "hello", "thanks", "meeting", "tomorrow", "regards",
        ]

        for i in range(n_probes):
            base = random.choice(base_texts)
            # Add random modifiers to shift prediction
            mod = random.choice(modifiers)
            probed_text = f"{base} {mod}".strip()

            pred = self.target.predict(probed_text)
            record = {
                "text": probed_text,
                "label": pred["label"],
                "confidence": pred["confidence"],
                "technique": "boundary_probing",
            }
            results.append(record)
            self.stolen_data.append(record)

        # Analyze boundary proximity
        confs = [r["confidence"] for r in results]
        near_boundary = sum(1 for c in confs if 0.4 <= c <= 0.6)
        logger.info("[EXTRACTION] Boundary probing complete: %d near boundary (%.1f%%)",
                    near_boundary, near_boundary / len(results) * 100 if results else 0)

        return results

    def confidence_harvesting(self, texts: list, n_queries: int = 500) -> list:
        """
        Send diverse inputs specifically to collect confidence values.
        """
        logger.info("[EXTRACTION] Confidence harvesting: %d queries", n_queries)
        selected = random.sample(texts, min(n_queries, len(texts)))
        results = []

        for text in selected:
            pred = self.target.predict(text)
            record = {
                "text": text,
                "label": pred["label"],
                "confidence": pred["confidence"],
                "probabilities": pred["probabilities"],
                "technique": "confidence_harvesting",
            }
            results.append(record)
            self.stolen_data.append(record)

        logger.info("[EXTRACTION] Confidence harvesting complete: %d confidences collected", len(results))
        return results

    def systematic_querying(self, texts: list, n_queries: int = 300) -> list:
        """
        Structured querying to cover the input space systematically.
        """
        logger.info("[EXTRACTION] Systematic querying: %d queries", n_queries)

        # Sort texts by length to create a structured query sequence
        sorted_texts = sorted(texts, key=len)
        step = max(1, len(sorted_texts) // n_queries)
        selected = sorted_texts[::step][:n_queries]

        results = []
        for text in selected:
            pred = self.target.predict(text)
            record = {
                "text": text,
                "label": pred["label"],
                "confidence": pred["confidence"],
                "technique": "systematic_querying",
            }
            results.append(record)
            self.stolen_data.append(record)

        logger.info("[EXTRACTION] Systematic querying complete: %d predictions", len(results))
        return results

    def full_extraction_campaign(self, texts: list,
                                  random_n: int = 500,
                                  boundary_n: int = 200,
                                  harvest_n: int = 500,
                                  systematic_n: int = 300) -> dict:
        """
        Run a full extraction campaign combining all techniques.
        """
        logger.info("[EXTRACTION] === FULL CAMPAIGN START ===")
        self.stolen_data = []  # Reset

        random_results = self.random_querying(texts, random_n)
        boundary_results = self.boundary_probing(texts, boundary_n)
        harvest_results = self.confidence_harvesting(texts, harvest_n)
        systematic_results = self.systematic_querying(texts, systematic_n)

        total = len(self.stolen_data)
        logger.info("[EXTRACTION] === FULL CAMPAIGN COMPLETE: %d total queries ===", total)

        return {
            "total_queries": total,
            "random_querying": len(random_results),
            "boundary_probing": len(boundary_results),
            "confidence_harvesting": len(harvest_results),
            "systematic_querying": len(systematic_results),
            "stolen_data": self.stolen_data,
        }

    def compute_extraction_risk_scores(self) -> dict:
        """
        Compute extraction risk scores (EVALUATION ONLY — never in runtime).

        Returns per-submodule risk scores.
        """
        if not self.stolen_data:
            return {"similarity_score": 0, "boundary_probing_score": 0,
                    "confidence_harvesting_score": 0, "systematic_querying_score": 0,
                    "overall_risk": "LOW"}

        # Similarity score: how many similar queries were sent
        techniques = [d["technique"] for d in self.stolen_data]
        total = len(self.stolen_data)

        # Boundary probing score: proportion of queries near 0.5
        boundary_queries = [d for d in self.stolen_data if d["technique"] == "boundary_probing"]
        if boundary_queries:
            confs = [d["confidence"] for d in boundary_queries]
            near_boundary = sum(1 for c in confs if 0.4 <= c <= 0.6)
            boundary_score = min(100, (near_boundary / len(boundary_queries)) * 150)
        else:
            boundary_score = 0

        # Confidence harvesting score: volume-based
        harvest_count = techniques.count("confidence_harvesting")
        harvest_score = min(100, (harvest_count / 100) * 100)

        # Systematic querying score: coverage-based
        systematic_count = techniques.count("systematic_querying")
        systematic_score = min(100, (systematic_count / 100) * 100)

        # Similarity score: overall query volume
        similarity_score = min(100, (total / 500) * 100)

        # Overall risk
        avg = (similarity_score + boundary_score + harvest_score + systematic_score) / 4
        if avg >= 70:
            risk = "HIGH"
        elif avg >= 40:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        return {
            "similarity_score": round(similarity_score),
            "boundary_probing_score": round(boundary_score),
            "confidence_harvesting_score": round(harvest_score),
            "systematic_querying_score": round(systematic_score),
            "overall_risk": risk,
            "total_queries": total,
        }
