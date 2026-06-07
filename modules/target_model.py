"""
Module 12 — Target Model Plugin Architecture

Provides a unified interface for the middleware to forward requests to
different target models (e.g., Ollama LLM, Scikit-Learn Spam Classifier).
"""

import os
import pickle
import logging
from pathlib import Path

from config import TARGET_MODEL_TYPE
from modules.ollama_client import OllamaClient

logger = logging.getLogger(__name__)


class SpamClassifierTarget:
    """Wrapper for the local Scikit-Learn Spam Classifier."""

    def __init__(self):
        self.base_dir = Path(__file__).resolve().parent.parent
        self.artifact_dir = self.base_dir / "spam_mail_project" / "artifacts"
        self.model_path = self.artifact_dir / "spam_nb_model.pkl"
        self.vectorizer_path = self.artifact_dir / "tfidf_vectorizer.pkl"

        self.model = None
        self.vectorizer = None
        self.healthy = False

        self._load_artifacts()

    def _load_artifacts(self):
        try:
            if not self.model_path.exists() or not self.vectorizer_path.exists():
                logger.error("Spam artifacts not found at %s", self.artifact_dir)
                return

            with open(self.model_path, "rb") as model_file:
                self.model = pickle.load(model_file)

            with open(self.vectorizer_path, "rb") as vectorizer_file:
                self.vectorizer = pickle.load(vectorizer_file)

            self.healthy = True
            logger.info("Spam Classifier Target loaded successfully.")
        except Exception as e:
            logger.error("Failed to load Spam Classifier: %s", str(e))

    def generate(self, prompt: str, system_prompt: str = None) -> dict:
        """Simulate LLM generate interface using the classifier."""
        if not self.healthy:
            return {"success": False, "error": "Spam Classifier is not healthy or missing artifacts."}

        try:
            # Clean and vectorize
            clean_msg = " ".join(prompt.lower().split())
            query_vector = self.vectorizer.transform([clean_msg])
            
            # Predict
            prediction = self.model.predict(query_vector)[0]
            label = "Spam" if prediction == 1 else "Ham"
            
            # Format to match what the console UI expects
            response_text = f"Prediction: {label}"
            
            return {
                "success": True,
                "response": response_text
            }
        except Exception as e:
            logger.error("Spam Classifier prediction failed: %s", str(e))
            return {"success": False, "error": str(e)}

    def get_status(self) -> dict:
        return {
            "healthy": self.healthy,
            "base_url": "local_scikit_learn",
            "model_available": self.healthy
        }


class TargetModelConnector:
    """
    Universal connector that routes middleware requests to the configured
    backend model plugin.
    """

    def __init__(self):
        self.target_type = TARGET_MODEL_TYPE.lower()
        self.model_name = "unknown"
        
        if self.target_type == "spam_classifier":
            self.plugin = SpamClassifierTarget()
            self.model_name = "spam_classifier"
        else:
            self.plugin = OllamaClient()
            self.model_name = self.plugin.model

    def generate(self, prompt: str, system_prompt: str = None) -> dict:
        """Route the generation request to the active plugin."""
        return self.plugin.generate(prompt, system_prompt)

    def get_status(self) -> dict:
        """Get health status of the active plugin."""
        status = self.plugin.get_status()
        status["plugin_type"] = self.target_type
        return status
