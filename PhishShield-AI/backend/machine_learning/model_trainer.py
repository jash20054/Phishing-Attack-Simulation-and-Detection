"""
PhishShield AI – ML Model Trainer
Trains ensemble classifiers (Random Forest + XGBoost) for phishing detection.
Saves trained models to disk for inference.
"""
import json
import logging
import os
import pickle
from datetime import datetime
from typing import Dict, List, Tuple

import numpy as np

logger = logging.getLogger(__name__)

MODEL_DIR = os.path.join(os.path.dirname(__file__), "models")
os.makedirs(MODEL_DIR, exist_ok=True)


class PhishingModelTrainer:
    """
    Trains URL and email phishing classifiers.
    Uses scikit-learn Random Forest + XGBoost ensemble voting.
    """

    def __init__(self):
        self.url_model = None
        self.email_model = None
        self.url_scaler = None
        self.email_scaler = None

    def train_url_classifier(self, X: np.ndarray, y: np.ndarray) -> Dict:
        """Train URL phishing classifier."""
        try:
            from sklearn.ensemble import RandomForestClassifier, VotingClassifier
            from sklearn.preprocessing import StandardScaler
            from sklearn.model_selection import cross_val_score
            from sklearn.metrics import classification_report
            from xgboost import XGBClassifier

            scaler = StandardScaler()
            X_scaled = scaler.fit_transform(X)

            rf = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42, n_jobs=-1)
            xgb = XGBClassifier(n_estimators=100, max_depth=6, learning_rate=0.1,
                               use_label_encoder=False, eval_metric="logloss", random_state=42)

            ensemble = VotingClassifier(
                estimators=[("rf", rf), ("xgb", xgb)],
                voting="soft",
                weights=[1, 2],
            )
            ensemble.fit(X_scaled, y)

            cv_scores = cross_val_score(ensemble, X_scaled, y, cv=5, scoring="f1")
            logger.info("URL model CV F1: %.4f ± %.4f", cv_scores.mean(), cv_scores.std())

            self.url_model = ensemble
            self.url_scaler = scaler
            self._save_model(ensemble, scaler, "url_model")

            return {
                "model": "url_classifier",
                "cv_f1_mean": round(cv_scores.mean(), 4),
                "cv_f1_std": round(cv_scores.std(), 4),
                "trained_at": datetime.utcnow().isoformat(),
                "n_samples": len(X),
            }
        except ImportError as exc:
            logger.error("ML dependencies not installed: %s", exc)
            return {"error": str(exc)}

    def train_email_classifier(self, X: np.ndarray, y: np.ndarray) -> Dict:
        """Train email phishing classifier."""
        try:
            from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
            from sklearn.ensemble import VotingClassifier
            from sklearn.preprocessing import StandardScaler
            from sklearn.model_selection import cross_val_score

            scaler = StandardScaler()
            X_scaled = scaler.fit_transform(X)

            rf = RandomForestClassifier(n_estimators=200, max_depth=12, random_state=42)
            gb = GradientBoostingClassifier(n_estimators=100, learning_rate=0.1, random_state=42)
            ensemble = VotingClassifier(
                estimators=[("rf", rf), ("gb", gb)],
                voting="soft",
            )
            ensemble.fit(X_scaled, y)

            cv_scores = cross_val_score(ensemble, X_scaled, y, cv=5, scoring="f1")
            logger.info("Email model CV F1: %.4f ± %.4f", cv_scores.mean(), cv_scores.std())

            self.email_model = ensemble
            self.email_scaler = scaler
            self._save_model(ensemble, scaler, "email_model")

            return {
                "model": "email_classifier",
                "cv_f1_mean": round(cv_scores.mean(), 4),
                "cv_f1_std": round(cv_scores.std(), 4),
                "trained_at": datetime.utcnow().isoformat(),
                "n_samples": len(X),
            }
        except ImportError as exc:
            logger.error("ML dependencies not installed: %s", exc)
            return {"error": str(exc)}

    def predict_url(self, features: List[float]) -> Tuple[int, float]:
        """Predict phishing probability for a URL feature vector."""
        if not self.url_model:
            self._load_model("url_model")
        if not self.url_model:
            return 0, 0.5  # Fallback

        X = np.array(features).reshape(1, -1)
        if self.url_scaler:
            X = self.url_scaler.transform(X)
        proba = self.url_model.predict_proba(X)[0][1]
        label = int(proba >= 0.5)
        return label, round(float(proba), 4)

    def predict_email(self, features: List[float]) -> Tuple[int, float]:
        """Predict phishing probability for an email feature vector."""
        if not self.email_model:
            self._load_model("email_model")
        if not self.email_model:
            return 0, 0.5

        X = np.array(features).reshape(1, -1)
        if self.email_scaler:
            X = self.email_scaler.transform(X)
        proba = self.email_model.predict_proba(X)[0][1]
        label = int(proba >= 0.5)
        return label, round(float(proba), 4)

    def _save_model(self, model, scaler, name: str):
        model_path = os.path.join(MODEL_DIR, f"{name}.pkl")
        scaler_path = os.path.join(MODEL_DIR, f"{name}_scaler.pkl")
        with open(model_path, "wb") as f:
            pickle.dump(model, f)
        with open(scaler_path, "wb") as f:
            pickle.dump(scaler, f)
        logger.info("Model saved: %s", model_path)

    def _load_model(self, name: str):
        model_path = os.path.join(MODEL_DIR, f"{name}.pkl")
        scaler_path = os.path.join(MODEL_DIR, f"{name}_scaler.pkl")
        try:
            with open(model_path, "rb") as f:
                model = pickle.load(f)
            with open(scaler_path, "rb") as f:
                scaler = pickle.load(f)
            if name == "url_model":
                self.url_model = model
                self.url_scaler = scaler
            else:
                self.email_model = model
                self.email_scaler = scaler
            logger.info("Model loaded: %s", name)
        except FileNotFoundError:
            logger.warning("Model not found: %s – using heuristic scoring", name)


# Singleton trainer instance
trainer = PhishingModelTrainer()
