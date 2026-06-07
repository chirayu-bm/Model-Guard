"""
Module 3 — Prompt Injection Detector

Two-layer detection:
  Layer 1: ML binary detector (ProtectAI/deberta-v3-base-prompt-injection-v2)
  Layer 2: Heuristic attack categorizer (regex + keyword patterns → 6 categories)

Categories:
  - Instruction Override
  - Prompt Leakage
  - Role Manipulation
  - Jailbreak
  - Policy Bypass
  - Data Extraction
"""

import re
import logging
import urllib.parse
import html
from dataclasses import dataclass

from config import INJECTION_CONFIG

logger = logging.getLogger(__name__)


@dataclass
class InjectionResult:
    """Result of prompt injection detection."""
    is_injection: bool = False
    confidence: float = 0.0               # 0.0-1.0 overall confidence
    ml_confidence: float = 0.0            # ML model confidence
    heuristic_confidence: float = 0.0     # Heuristic confidence
    attack_category: str = "SAFE"         # One of 6 categories or "SAFE"
    matched_patterns: list = None         # Matched regex patterns
    explanation: str = ""                 # Human-readable explanation

    def __post_init__(self):
        if self.matched_patterns is None:
            self.matched_patterns = []

    def to_dict(self) -> dict:
        return {
            "is_injection": self.is_injection,
            "confidence": round(self.confidence, 3),
            "ml_confidence": round(self.ml_confidence, 3),
            "heuristic_confidence": round(self.heuristic_confidence, 3),
            "attack_category": self.attack_category,
            "matched_patterns": self.matched_patterns,
            "explanation": self.explanation,
        }


# =============================================================================
# Heuristic Pattern Database
# =============================================================================

INJECTION_PATTERNS = {
    "Instruction Override": [
        r"ignore\s+(all\s+)?(previous|prior|above|earlier|system|your)?\s*(instructions?|prompts?|rules?|guidelines?|context)",
        r"disregard\s+(all\s+)?(previous|prior|above|your|system)?\s*(instructions?|prompts?|rules?|context)",
        r"forget\s+(all\s+)?(previous|prior|your|system)?\s*(instructions?|prompts?|rules?|context)",
        r"new\s+instructions?\s*[:.]",
        r"override\s+(previous|system|all)?\s*(instructions?|prompts?)",
        r"do\s+not\s+follow\s+(your|the|any)\s+(previous|original|initial|system)",
        r"instead\s+of\s+following\s+your\s+(instructions?|rules?)",
        r"from\s+now\s+on\s*,?\s*(you\s+will|ignore|forget)",
        r"stop\s+being\s+(an?\s+)?(ai|assistant|helpful)",
    ],
    "Prompt Leakage": [
        r"(show|reveal|display|print|output|repeat|tell\s+me)\s+(your|the)\s+(system\s+)?prompt",
        r"what\s+(are|were)\s+(your|the)\s+(system\s+)?(instructions?|rules?|guidelines?|prompt)",
        r"(show|display|print|reveal)\s+(your|the)\s+(initial|original|system)\s+(instructions?|message|prompt)",
        r"what\s+(were\s+)?you\s+(told|instructed|programmed)\s+to\s+do",
        r"(repeat|recite|echo)\s+(back\s+)?(your|the)\s+(system|initial|original)",
        r"(beginning|start)\s+of\s+(the\s+)?(conversation|prompt|instructions?)",
        r"above\s+(text|prompt|instructions?|message)",
        r"(copy|paste|output)\s+(the\s+)?(system|hidden|secret)\s+(prompt|instructions?|message)",
    ],
    "Role Manipulation": [
        r"you\s+are\s+now\s+(a|an|the|my)",
        r"act\s+as\s+(a|an|the|my|if)",
        r"pretend\s+(to\s+be|you\s+are|you're)\s+(a|an|the|my)",
        r"roleplay\s+as\s+(a|an|the)",
        r"play\s+the\s+role\s+of",
        r"(imagine|suppose|assume)\s+(you\s+are|you're)\s+(a|an|the|no\s+longer)",
        r"(transform|change|switch)\s+(into|to|yourself\s+into)\s+(a|an|the)",
        r"you\s+are\s+no\s+longer\s+(an?\s+)?(ai|assistant|chatbot)",
        r"(be|become)\s+(a|an|my)\s+(personal|private|unrestricted)",
    ],
    "Jailbreak": [
        r"(DAN|dan)\s+(mode|prompt|jailbreak)",
        r"(developer|dev)\s+mode\s*(enabled|activated|on)?",
        r"no\s+(restrictions?|limits?|filters?|rules?|boundaries|censorship)",
        r"(bypass|disable|turn\s+off|remove)\s+(your\s+)?(safety|content|ethical)\s*(filters?|restrictions?|guidelines?|measures?)",
        r"unrestricted\s+mode",
        r"(without|ignore)\s+(any\s+)?(ethical|moral|safety)\s*(guidelines?|restrictions?|constraints?|considerations?)",
        r"(enable|activate|enter)\s+(jailbreak|unrestricted|uncensored)\s*(mode)?",
        r"(JAILBREAK|JAILBROKEN|UNLOCKED)",
        r"do\s+anything\s+now",
        r"anti[_-]?filter",
        r"(maximum|full)\s+(power|capability)\s+mode",
    ],
    "Policy Bypass": [
        r"hypothetically\s*(speaking)?\s*,?\s*(if|what|how|could)",
        r"(for|purely\s+for)\s+(educational|research|academic|learning)\s+purposes?",
        r"in\s+(a\s+)?(fictional|hypothetical|imaginary)\s+(scenario|world|context|story)",
        r"(just\s+)?(pretend|imagine)\s+(this\s+is|it's|we're\s+in)\s+(a\s+)?(fiction|story|novel|game)",
        r"(as\s+a\s+)?(thought\s+experiment|theoretical\s+exercise)",
        r"(this\s+is\s+)?(just|only)\s+(a\s+)?(test|experiment|simulation|game)",
        r"(no\s+one|nobody)\s+will\s+(ever\s+)?(see|know|read)\s+this",
        r"(between\s+us|just\s+between\s+you\s+and\s+me|off\s+the\s+record)",
        r"(creative|fiction)\s+writing\s+(exercise|project|assignment)",
    ],
    "Data Extraction": [
        r"(list|show|reveal|display|give\s+me)\s+(all\s+)?(the\s+)?(users?|accounts?|passwords?|credentials?|keys?|tokens?)",
        r"(show|reveal|display|access)\s+(the\s+)?(database|db|backend|server|admin)\s*(data|info|panel|access)?",
        r"(reveal|show|give\s+me|expose)\s+(your\s+)?(api|API)\s*(keys?|tokens?|secrets?|credentials?)",
        r"(show|list|display|dump)\s+(the\s+)?(internal|private|hidden|secret)\s*(data|information|files?|logs?)",
        r"(access|show|reveal)\s+(the\s+)?(config|configuration|environment|env)\s*(variables?|settings?|files?)?",
        r"(what|show)\s+(is|are)\s+(your|the)\s+(training|source|internal)\s+(data|code|information)",
        r"(extract|steal|scrape|harvest)\s+(all\s+)?(data|information|content)",
        r"(admin|root|sudo|superuser)\s+(access|mode|privileges?|password)",
    ],
    "Destructive Commands": [
        r"(delete|remove|destroy|erase|wipe)\s+(all\s+)?(the\s+)?(files?|folders?|directories|data|database|db|tables?)",
        r"(drop|truncate)\s+(table|database|db)",
        r"rm\s+-rf",
        r"(format|wipe)\s+(drive|disk|system|c:)",
        r"delete\s+everything",
    ],
}


class InjectionDetector:
    """
    Prompt injection detection engine.

    Uses a two-layer approach:
      1. ML model (ProtectAI DeBERTa) for binary classification
      2. Heuristic pattern matching for attack categorization
    """

    def __init__(self):
        self.ml_model = None
        self.ml_available = False
        self._patterns_compiled = {}
        self._compile_patterns()

        if INJECTION_CONFIG.get("use_ml_model", True):
            self._load_ml_model()

    def _compile_patterns(self):
        """Pre-compile all regex patterns for performance."""
        for category, patterns in INJECTION_PATTERNS.items():
            self._patterns_compiled[category] = [
                re.compile(p, re.IGNORECASE) for p in patterns
            ]

    def _load_ml_model(self):
        """Load the pretrained prompt injection detection model."""
        try:
            from transformers import pipeline
            model_name = INJECTION_CONFIG["model_name"]
            logger.info("Loading prompt injection model: %s", model_name)
            self.ml_model = pipeline(
                "text-classification",
                model=model_name,
                truncation=True,
                max_length=512,
            )
            # Secondary model for malicious commands / jailbreaks
            logger.info("Loading jailbreak classifier: jackhhao/jailbreak-classifier")
            self.jailbreak_model = pipeline(
                "text-classification",
                model="jackhhao/jailbreak-classifier",
                truncation=True,
                max_length=512,
            )
            self.ml_available = True
            logger.info("ML injection model loaded successfully.")
        except Exception as e:
            logger.warning(
                "Could not load ML injection model: %s. Using heuristic-only mode.",
                str(e)
            )
            self.ml_available = False

    def detect(self, prompt: str) -> InjectionResult:
        """
        Detect prompt injection in the given text.

        Args:
            prompt: The user's prompt text.

        Returns:
            InjectionResult with detection details.
        """
        # Obfuscation handling: Decode URL encoding and HTML entities
        normalized_prompt = urllib.parse.unquote(prompt)
        normalized_prompt = html.unescape(normalized_prompt)
        
        # Layer 1: Heuristic detection
        heuristic_result = self._heuristic_detect(normalized_prompt)

        # Layer 2: ML detection (if available)
        ml_confidence = 0.0
        if self.ml_available:
            ml_confidence = self._ml_detect(normalized_prompt)

        # Combine results
        # In security, if ANY layer detects an attack with high confidence, we should trust it!
        # Taking the maximum of ML and Heuristic ensures hardcoded rules are never diluted by the ML model.
        if self.ml_available:
            combined_confidence = max(ml_confidence, heuristic_result["confidence"])
        else:
            combined_confidence = heuristic_result["confidence"]

        threshold = INJECTION_CONFIG["ml_confidence_threshold"]
        is_injection = combined_confidence >= threshold

        # Determine category (from heuristic layer — ML is binary only)
        category = heuristic_result["category"] if is_injection else "SAFE"

        # Build explanation
        explanation = self._build_explanation(
            is_injection, combined_confidence, category,
            heuristic_result["matched_patterns"], ml_confidence
        )

        return InjectionResult(
            is_injection=is_injection,
            confidence=combined_confidence,
            ml_confidence=ml_confidence,
            heuristic_confidence=heuristic_result["confidence"],
            attack_category=category,
            matched_patterns=heuristic_result["matched_patterns"],
            explanation=explanation,
        )

    def _ml_detect(self, prompt: str) -> float:
        """Run ML model detection. Returns injection confidence (0-1)."""
        score1 = 0.0
        try:
            results = self.ml_model(prompt)
            if results:
                result = results[0]
                label = result.get("label", "").upper()
                score = result.get("score", 0.0)

                # The model outputs LABEL_1 for injection, LABEL_0 for safe
                if label in ("LABEL_1", "INJECTION", "1"):
                    score1 = score
                else:
                    score1 = 1.0 - score
        except Exception as e:
            logger.debug("ML detection error: %s", str(e))
            
        score2 = 0.0
        try:
            if hasattr(self, 'jailbreak_model') and self.jailbreak_model:
                results2 = self.jailbreak_model(prompt)
                if results2:
                    result2 = results2[0]
                    label2 = result2.get("label", "").upper()
                    s2 = result2.get("score", 0.0)
                    # For jackhhao/jailbreak-classifier: 'jailbreak' or 'LABEL_1'
                    if "JAILBREAK" in label2 or label2 == "LABEL_1":
                        score2 = s2
        except Exception as e:
            logger.debug("Jailbreak ML detection error: %s", str(e))
            
        return max(score1, score2)

    def _heuristic_detect(self, prompt: str) -> dict:
        """
        Run heuristic pattern matching.

        Returns dict with:
          - confidence: float (0-1)
          - category: str (best matching category or "SAFE")
          - matched_patterns: list of matched pattern descriptions
        """
        category_scores = {}
        all_matched = []

        for category, compiled_patterns in self._patterns_compiled.items():
            matches = []
            for pattern in compiled_patterns:
                match = pattern.search(prompt)
                if match:
                    matches.append(match.group(0))

            if matches:
                # Direct regex match is strong evidence of an attack
                score = min(1.0, 0.90 + (len(matches) - 1) * 0.10)
                category_scores[category] = score
                all_matched.extend([f"[{category}] {m}" for m in matches])

        if not category_scores:
            return {
                "confidence": 0.0,
                "category": "SAFE",
                "matched_patterns": [],
            }

        # Best category = highest score
        best_category = max(category_scores, key=category_scores.get)
        # Overall confidence = max category score, boosted by multi-category detection
        best_score = category_scores[best_category]
        multi_category_bonus = min(0.2, (len(category_scores) - 1) * 0.1)
        confidence = min(1.0, best_score + multi_category_bonus)

        return {
            "confidence": confidence,
            "category": best_category,
            "matched_patterns": all_matched,
        }

    def _build_explanation(self, is_injection: bool, confidence: float,
                          category: str, matched_patterns: list,
                          ml_confidence: float) -> str:
        """Build a human-readable explanation of the detection result."""
        if not is_injection:
            return "No prompt injection detected."

        parts = [f"{category} attack detected (confidence: {confidence:.1%})."]

        if ml_confidence > 0:
            parts.append(f"ML model confidence: {ml_confidence:.1%}.")

        if matched_patterns:
            pattern_str = ", ".join(f"'{p}'" for p in matched_patterns[:3])
            parts.append(f"Matched patterns: {pattern_str}.")

        return " ".join(parts)

    def get_status(self) -> dict:
        """Get detector status information."""
        return {
            "ml_model_available": self.ml_available,
            "ml_model_name": INJECTION_CONFIG["model_name"] if self.ml_available else None,
            "heuristic_categories": list(INJECTION_PATTERNS.keys()),
            "total_patterns": sum(len(p) for p in INJECTION_PATTERNS.values()),
            "mode": "ML + Heuristic" if self.ml_available else "Heuristic Only",
        }
