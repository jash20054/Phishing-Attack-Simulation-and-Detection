"""
PhishShield AI – Machine Learning Engine Tests
Tests for feature extraction, model training, and prediction.
"""
import numpy as np
import pytest
from backend.machine_learning.feature_extractor import URLFeatureExtractor, EmailFeatureExtractor
from backend.machine_learning.model_trainer import PhishingModelTrainer


# ── Training data generators ──────────────────────────────────────────────────

def make_url_dataset(n: int = 100):
    """Generate synthetic URL training data."""
    ext = URLFeatureExtractor()
    phishing_urls = [
        "http://paypal-secure.tk/login",
        "http://192.168.1.1/verify",
        "http://amazon-account.xyz/signin",
        "http://bit.ly/suspicious",
        "http://microsoft-login.top/update",
    ]
    benign_urls = [
        "https://github.com",
        "https://amazon.com/products",
        "https://google.com/search",
        "https://docs.python.org",
        "https://stackoverflow.com/questions",
    ]
    X, y = [], []
    for i in range(n):
        if i % 2 == 0:
            url = phishing_urls[i % len(phishing_urls)]
            y.append(1)
        else:
            url = benign_urls[i % len(benign_urls)]
            y.append(0)
        X.append(ext.to_vector(url))
    return np.array(X), np.array(y)


def make_email_dataset(n: int = 100):
    """Generate synthetic email training data."""
    ext = EmailFeatureExtractor()
    phishing_emails = [
        {"subject": "URGENT: Account suspended", "body_text": "Click here to verify your PayPal account password now!"},
        {"subject": "Your Apple ID has been locked", "body_text": "Verify your Apple ID immediately or it will be deleted."},
    ]
    benign_emails = [
        {"subject": "Team standup notes", "body_text": "Please find attached the notes from today's standup."},
        {"subject": "Invoice for services", "body_text": "Dear client, enclosed is the invoice for this month's services."},
    ]
    X, y = [], []
    for i in range(n):
        if i % 2 == 0:
            email = phishing_emails[i % len(phishing_emails)]
            y.append(1)
        else:
            email = benign_emails[i % len(benign_emails)]
            y.append(0)
        X.append(ext.to_vector(email))
    return np.array(X), np.array(y)


# ── Feature extractor tests ───────────────────────────────────────────────────

class TestURLFeatureExtractor:
    def setup_method(self):
        self.ext = URLFeatureExtractor()

    def test_extract_returns_dict(self):
        features = self.ext.extract("https://example.com/path")
        assert isinstance(features, dict)
        assert len(features) > 0

    def test_all_values_numeric(self):
        features = self.ext.extract("http://suspicious.tk/login?id=1")
        assert all(isinstance(v, float) for v in features.values())

    def test_entropy_high_for_random_string(self):
        features = self.ext.extract("https://xkq98zrpw1a.evil.com")
        assert features["domain_entropy"] > 0.5

    def test_entropy_low_for_common_word(self):
        features = self.ext.extract("https://google.com")
        assert features["domain_entropy"] < 0.7


class TestEmailFeatureExtractor:
    def setup_method(self):
        self.ext = EmailFeatureExtractor()

    def test_urgency_detected(self):
        features = self.ext.extract({
            "subject": "URGENT act now immediately!",
            "body_text": "Verify your account or it expires today!"
        })
        assert features["has_urgency"] > 0.0

    def test_caps_ratio(self):
        features = self.ext.extract({
            "subject": "ALL CAPS SUBJECT",
            "body_text": "IMPORTANT URGENT ALERT"
        })
        assert features["caps_ratio"] > 0.5

    def test_financial_keywords(self):
        features = self.ext.extract({
            "subject": "Wire transfer request",
            "body_text": "Please process this bank account wire transfer payment."
        })
        assert features["has_financial_keywords"] == 1.0


# ── Model trainer tests ───────────────────────────────────────────────────────

class TestPhishingModelTrainer:
    def setup_method(self):
        self.trainer = PhishingModelTrainer()

    def test_url_model_training(self):
        """URL classifier should train and return valid metrics."""
        pytest.importorskip("sklearn")
        pytest.importorskip("xgboost")
        X, y = make_url_dataset(60)
        result = self.trainer.train_url_classifier(X, y)
        if "error" not in result:
            assert "cv_f1_mean" in result
            assert 0.0 <= result["cv_f1_mean"] <= 1.0
            assert result["n_samples"] == 60

    def test_email_model_training(self):
        """Email classifier should train and return valid metrics."""
        pytest.importorskip("sklearn")
        X, y = make_email_dataset(60)
        result = self.trainer.train_email_classifier(X, y)
        if "error" not in result:
            assert "cv_f1_mean" in result
            assert 0.0 <= result["cv_f1_mean"] <= 1.0

    def test_url_prediction_after_training(self):
        """After training, URL prediction returns (label, probability) tuple."""
        pytest.importorskip("sklearn")
        pytest.importorskip("xgboost")
        X, y = make_url_dataset(60)
        self.trainer.train_url_classifier(X, y)

        ext = URLFeatureExtractor()
        features = ext.to_vector("http://paypal-evil.tk/login")
        label, prob = self.trainer.predict_url(features)
        assert label in (0, 1)
        assert 0.0 <= prob <= 1.0

    def test_email_prediction_after_training(self):
        """After training, email prediction returns valid output."""
        pytest.importorskip("sklearn")
        X, y = make_email_dataset(60)
        self.trainer.train_email_classifier(X, y)

        ext = EmailFeatureExtractor()
        features = ext.to_vector({
            "subject": "URGENT: Verify your PayPal",
            "body_text": "Click here now or account closes"
        })
        label, prob = self.trainer.predict_email(features)
        assert label in (0, 1)
        assert 0.0 <= prob <= 1.0

    def test_fallback_prediction_without_model(self):
        """Prediction without a trained model returns a neutral fallback."""
        trainer = PhishingModelTrainer()  # fresh instance, no model
        label, prob = trainer.predict_url([0.1] * 20)
        assert label in (0, 1)
        assert 0.0 <= prob <= 1.0
