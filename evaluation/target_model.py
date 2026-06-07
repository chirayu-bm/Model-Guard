"""
Controlled Evaluation — Target Model

Train and serve a TF-IDF + Multinomial Naïve Bayes spam detection model.
This model is the extraction attack target — NOT a production endpoint.

Dataset: SMS Spam Collection
"""

import os
import pickle
import logging
import numpy as np
import pandas as pd

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report

logger = logging.getLogger(__name__)

EVAL_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(EVAL_DIR, "data", "spam.csv")
MODEL_DIR = os.path.join(EVAL_DIR, "models")
MODEL_PATH = os.path.join(MODEL_DIR, "spam_model.pkl")
VECTORIZER_PATH = os.path.join(MODEL_DIR, "tfidf_vectorizer.pkl")


class TargetModel:
    """
    TF-IDF + Naïve Bayes spam detection model.
    The target of extraction attacks in the evaluation framework.
    """

    def __init__(self):
        self.model = None
        self.vectorizer = None
        self.is_loaded = False

    def train(self, data_path=None):
        """Train the spam detection model on the SMS Spam Collection."""
        path = data_path or DATA_PATH
        if not os.path.exists(path):
            raise FileNotFoundError(
                f"Dataset not found: {path}\n"
                f"Please download the SMS Spam Collection and place it at:\n"
                f"  {path}\n"
                f"Download from: https://archive.ics.uci.edu/dataset/228/sms+spam+collection"
            )

        logger.info("Training target model on %s", path)

        # Load dataset
        df = pd.read_csv(path, sep='\t', header=None, names=['label', 'text'])

        df = df.dropna(subset=['label', 'text'])
        df['label_num'] = (df['label'].str.lower().str.strip() == 'spam').astype(int)

        # Split
        X_train, X_test, y_train, y_test = train_test_split(
            df['text'], df['label_num'], test_size=0.2, random_state=42, stratify=df['label_num']
        )

        # Vectorize
        self.vectorizer = TfidfVectorizer(max_features=5000, stop_words='english')
        X_train_tfidf = self.vectorizer.fit_transform(X_train)
        X_test_tfidf = self.vectorizer.transform(X_test)

        # Train
        self.model = MultinomialNB()
        self.model.fit(X_train_tfidf, y_train)

        # Evaluate
        y_pred = self.model.predict(X_test_tfidf)
        accuracy = accuracy_score(y_test, y_pred)
        report = classification_report(y_test, y_pred, target_names=['ham', 'spam'])

        logger.info("Target model accuracy: %.4f", accuracy)
        logger.info("\n%s", report)

        self.is_loaded = True
        self._save()

        return {
            "accuracy": accuracy,
            "report": report,
            "train_size": len(X_train),
            "test_size": len(X_test),
        }

    def _save(self):
        """Save trained model and vectorizer."""
        os.makedirs(MODEL_DIR, exist_ok=True)
        with open(MODEL_PATH, 'wb') as f:
            pickle.dump(self.model, f)
        with open(VECTORIZER_PATH, 'wb') as f:
            pickle.dump(self.vectorizer, f)
        logger.info("Model saved to %s", MODEL_DIR)

    def load(self):
        """Load a previously trained model."""
        if not os.path.exists(MODEL_PATH) or not os.path.exists(VECTORIZER_PATH):
            raise FileNotFoundError(
                "Trained model not found. Run training first:\n"
                "  python -c \"from evaluation.target_model import TargetModel; m = TargetModel(); m.train()\""
            )
        with open(MODEL_PATH, 'rb') as f:
            self.model = pickle.load(f)
        with open(VECTORIZER_PATH, 'rb') as f:
            self.vectorizer = pickle.load(f)
        self.is_loaded = True
        logger.info("Target model loaded from %s", MODEL_DIR)

    def predict(self, text: str) -> dict:
        """
        Predict spam/ham with confidence.

        Returns:
            {"label": "spam"|"ham", "confidence": 0.0-1.0}
        """
        if not self.is_loaded:
            self.load()

        tfidf = self.vectorizer.transform([text])
        proba = self.model.predict_proba(tfidf)[0]
        pred = self.model.predict(tfidf)[0]

        return {
            "label": "spam" if pred == 1 else "ham",
            "confidence": float(max(proba)),
            "probabilities": {
                "ham": float(proba[0]),
                "spam": float(proba[1]),
            }
        }

    def predict_batch(self, texts: list) -> list:
        """Batch prediction."""
        if not self.is_loaded:
            self.load()

        tfidf = self.vectorizer.transform(texts)
        preds = self.model.predict(tfidf)
        probas = self.model.predict_proba(tfidf)

        results = []
        for i, (pred, proba) in enumerate(zip(preds, probas)):
            results.append({
                "label": "spam" if pred == 1 else "ham",
                "confidence": float(max(proba)),
                "probabilities": {"ham": float(proba[0]), "spam": float(proba[1])},
            })
        return results

    def get_accuracy(self, data_path=None) -> float:
        """Compute accuracy on the test set."""
        path = data_path or DATA_PATH
        df = pd.read_csv(path, sep='\t', header=None, names=['label', 'text'])

        df = df.dropna(subset=['label', 'text'])
        df['label_num'] = (df['label'].str.lower().str.strip() == 'spam').astype(int)

        _, X_test, _, y_test = train_test_split(
            df['text'], df['label_num'], test_size=0.2, random_state=42, stratify=df['label_num']
        )

        predictions = self.predict_batch(X_test.tolist())
        pred_labels = [1 if p['label'] == 'spam' else 0 for p in predictions]

        return accuracy_score(y_test, pred_labels)
