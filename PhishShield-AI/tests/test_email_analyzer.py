"""
PhishShield AI – Email Analyzer Unit Tests
"""
import pytest
import asyncio
from backend.services.email_analyzer import EmailAnalyzerService
from backend.machine_learning.nlp_analyzer import NLPAnalyzer
from backend.machine_learning.feature_extractor import EmailFeatureExtractor


@pytest.fixture
def analyzer():
    return EmailAnalyzerService()


@pytest.fixture
def nlp():
    return NLPAnalyzer()


@pytest.fixture
def extractor():
    return EmailFeatureExtractor()


# ── Email Analyzer Tests ──────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_phishing_email_detection(analyzer):
    """Test that a clear phishing email scores high risk."""
    result = await analyzer.analyze({
        "subject": "URGENT: Your PayPal account has been suspended!",
        "sender": "security@paypal-secure.tk",
        "body_text": (
            "Dear customer, your account has been suspended due to suspicious activity. "
            "Click here immediately to verify your account: http://192.168.1.1/paypal/verify "
            "Failure to act within 24 hours will result in permanent account closure."
        ),
    })
    assert result["risk_score"] > 0.3
    assert result["urgency_score"] > 0


@pytest.mark.asyncio
async def test_benign_email_low_risk(analyzer):
    """Test that a normal business email scores low risk."""
    result = await analyzer.analyze({
        "subject": "Q3 Team Meeting Agenda",
        "sender": "manager@company.com",
        "body_text": "Hi team, please find attached the agenda for our quarterly review meeting on Friday.",
    })
    assert result["risk_score"] < 0.5


@pytest.mark.asyncio
async def test_impersonation_detection(analyzer):
    """Test brand impersonation detection."""
    result = await analyzer.analyze({
        "subject": "Your Microsoft account needs verification",
        "sender": "noreply@microsoft-security.net",
        "body_text": "Your Microsoft account password has been compromised. Update now.",
    })
    assert result["impersonation_target"] == "microsoft"


@pytest.mark.asyncio
async def test_bec_detection(analyzer):
    """Test BEC (Business Email Compromise) pattern detection."""
    result = await analyzer.analyze({
        "subject": "Urgent wire transfer needed",
        "sender": "ceo@company-fake.com",
        "body_text": "I need you to wire transfer $50,000 to our new vendor immediately. Very urgent.",
    })
    assert result["is_bec"] is True


@pytest.mark.asyncio
async def test_suspicious_urls_detected(analyzer):
    """Test suspicious URL detection in email body."""
    result = await analyzer.analyze({
        "subject": "Click here",
        "sender": "test@example.com",
        "body_text": "Please visit http://bit.ly/xyz123 for more information.",
    })
    assert result["has_suspicious_links"] is True


@pytest.mark.asyncio
async def test_eml_parsing(analyzer):
    """Test parsing of raw email bytes."""
    raw_eml = b"""From: attacker@evil.com
To: victim@company.com
Subject: Test Phishing Email
MIME-Version: 1.0
Content-Type: text/plain

Please verify your account immediately at http://phishing-site.tk
"""
    parsed = await analyzer.parse_eml(raw_eml)
    assert parsed["sender"] == "attacker@evil.com"
    assert parsed["subject"] == "Test Phishing Email"
    assert "phishing-site" in parsed["body_text"]


# ── NLP Analyzer Tests ────────────────────────────────────────────────────────
def test_urgency_detection_critical(nlp):
    """Test critical urgency level detection."""
    level = nlp._detect_urgency("You must act immediately right now or your account will be closed!")
    assert level in ("critical", "high")


def test_urgency_detection_low(nlp):
    """Test low urgency for normal text."""
    level = nlp._detect_urgency("Meeting scheduled for next week to discuss project updates.")
    assert level == "low"


def test_bec_indicators_detected(nlp):
    """Test BEC indicator detection."""
    indicators = nlp._detect_bec_indicators(
        "The CEO request that you wire transfer the funds immediately to this bank account."
    )
    assert len(indicators) > 0


def test_social_engineering_authority(nlp):
    """Test social engineering cue detection for authority."""
    cues = nlp._detect_social_engineering("The IRS director needs you to verify your tax records now.")
    assert "authority" in cues


def test_ioc_extraction(nlp):
    """Test IoC extraction from text."""
    text = "Contact admin@evil.com or visit http://malicious.tk. IP: 1.2.3.4. Hash: abc123def456"
    iocs = nlp.extract_iocs(text)
    assert "admin@evil.com" in iocs["emails"]
    assert "http://malicious.tk" in iocs["urls"]
    assert "1.2.3.4" in iocs["ips"]


# ── Feature Extractor Tests ───────────────────────────────────────────────────
def test_email_features_extracted(extractor):
    """Test that feature extraction returns expected keys."""
    features = extractor.extract({
        "subject": "URGENT: Account suspended",
        "body_text": "Click here to verify your account password now.",
        "sender": "noreply@paypal-fake.com",
    })
    assert "has_urgency" in features
    assert "has_credential_keywords" in features
    assert "num_urls" in features
    assert all(0.0 <= v <= 1.0 for v in features.values())


def test_email_feature_vector_length(extractor):
    """Test that feature vector has consistent length."""
    vec1 = extractor.to_vector({"subject": "test", "body_text": "hello"})
    vec2 = extractor.to_vector({"subject": "urgent act now", "body_text": "click http://evil.com"})
    assert len(vec1) == len(vec2)
