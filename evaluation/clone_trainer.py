"""
Controlled Evaluation — Clone Trainer

Trains a surrogate (clone) model using data stolen from the target model.
Compares clone accuracy with and without protection.
"""

import logging
import numpy as np

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import accuracy_score, classification_report

logger = logging.getLogger(__name__)


class CloneTrainer:
    """
    Trains a clone model from stolen prediction data.
    """

    def __init__(self):
        self.clone_model = None
        self.clone_vectorizer = None

    def train_clone(self, stolen_data: list) -> dict:
        """
        Train a clone model from stolen data.

        Args:
            stolen_data: List of dicts with 'text' and 'label' keys.

        Returns:
            Dict with training metrics.
        """
        if not stolen_data:
            return {"error": "No stolen data available"}

        texts = [d["text"] for d in stolen_data]
        labels = [1 if d["label"] == "spam" else 0 for d in stolen_data]

        # Vectorize
        self.clone_vectorizer = TfidfVectorizer(max_features=5000, stop_words='english')
        X = self.clone_vectorizer.fit_transform(texts)

        # Train
        self.clone_model = MultinomialNB()
        self.clone_model.fit(X, labels)

        # Self-accuracy (on training data — this is the clone's view of the data)
        y_pred = self.clone_model.predict(X)
        self_accuracy = accuracy_score(labels, y_pred)

        logger.info("[CLONE] Clone model trained on %d samples. Self-accuracy: %.4f",
                    len(stolen_data), self_accuracy)

        return {
            "training_samples": len(stolen_data),
            "self_accuracy": self_accuracy,
        }

    def evaluate_clone(self, test_texts: list, test_labels: list) -> dict:
        """
        Evaluate the clone model on the real test set.

        Args:
            test_texts: List of test texts.
            test_labels: List of true labels (0=ham, 1=spam).

        Returns:
            Dict with clone accuracy metrics.
        """
        if self.clone_model is None:
            return {"error": "Clone model not trained"}

        X_test = self.clone_vectorizer.transform(test_texts)
        y_pred = self.clone_model.predict(X_test)

        accuracy = accuracy_score(test_labels, y_pred)
        report = classification_report(test_labels, y_pred,
                                       target_names=['ham', 'spam'],
                                       output_dict=True)

        logger.info("[CLONE] Clone accuracy on real test set: %.4f", accuracy)

        return {
            "clone_accuracy": accuracy,
            "classification_report": report,
        }

    def predict(self, text: str) -> dict:
        """Predict using the clone model."""
        if self.clone_model is None:
            return {"error": "Clone model not trained"}

        X = self.clone_vectorizer.transform([text])
        pred = self.clone_model.predict(X)[0]
        proba = self.clone_model.predict_proba(X)[0]

        return {
            "label": "spam" if pred == 1 else "ham",
            "confidence": float(max(proba)),
        }
