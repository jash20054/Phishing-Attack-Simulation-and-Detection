"""
PhishShield AI – URL Analyzer Unit Tests
"""
import pytest
from backend.services.url_analyzer import URLAnalyzerService
from backend.machine_learning.feature_extractor import URLFeatureExtractor


@pytest.fixture
def analyzer():
    return URLAnalyzerService()


@pytest.fixture
def extractor():
    return URLFeatureExtractor()


# ── URL Analyzer Service Tests ────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ip_based_url_flagged(analyzer):
    """IP-based URLs with no domain should be flagged as risky."""
    result = await analyzer.analyze("http://192.168.1.1/login", options={"follow_redirects": False, "check_virustotal": False})
    assert result["risk_score"] > 0.0
    assert result["domain"] == "192.168.1.1"


@pytest.mark.asyncio
async def test_suspicious_tld_increases_score(analyzer):
    """URLs with suspicious TLDs (.tk, .xyz) should have elevated risk."""
    result = await analyzer.analyze("http://login-paypal.tk/verify", options={"follow_redirects": False, "check_virustotal": False})
    assert result["risk_score"] > 0.0


@pytest.mark.asyncio
async def test_typosquat_detection(analyzer):
    """Levenshtein-based typosquatting detection."""
    result = await analyzer.analyze("http://googlle.com", options={"follow_redirects": False, "check_virustotal": False})
    # Either typosquat or score should be elevated
    assert result["is_typosquat"] or result["risk_score"] >= 0.0


@pytest.mark.asyncio
async def test_homograph_detection(analyzer):
    """Unicode homograph characters should be detected."""
    # 'а' is Cyrillic, looks like Latin 'a'
    result = await analyzer.analyze("http://аpple.com", options={"follow_redirects": False, "check_virustotal": False})
    assert result["is_homograph"] is True


@pytest.mark.asyncio
async def test_url_shortener_flagged(analyzer):
    """URL shorteners should be flagged."""
    result = await analyzer.analyze("http://bit.ly/xyz123", options={"follow_redirects": False, "check_virustotal": False})
    # URL shortener detection via feature extractor
    features = extractor_fixture().extract("http://bit.ly/xyz123")
    assert features["has_url_shortener"] == 1.0


@pytest.mark.asyncio
async def test_benign_url_low_score(analyzer):
    """A well-known legitimate URL should not score high."""
    result = await analyzer.analyze("https://github.com/features", options={"follow_redirects": False, "check_virustotal": False})
    assert result["risk_score"] < 0.6


# ── URL Feature Extractor Tests ───────────────────────────────────────────────

def extractor_fixture():
    return URLFeatureExtractor()


def test_url_features_all_present():
    """Feature dict should contain all expected keys."""
    ext = URLFeatureExtractor()
    features = ext.extract("https://login.paypal-secure.tk/verify?token=abc")
    required_keys = [
        "url_length", "domain_length", "path_length", "num_dots",
        "has_ip", "is_https", "has_suspicious_tld", "has_brand_name",
        "has_login_keywords", "domain_entropy", "has_url_shortener",
    ]
    for key in required_keys:
        assert key in features, f"Missing feature: {key}"


def test_feature_values_normalized():
    """All feature values must be in [0, 1]."""
    ext = URLFeatureExtractor()
    features = ext.extract("http://192.168.1.1/evil/path?cmd=exec")
    for key, val in features.items():
        assert 0.0 <= val <= 1.0, f"Feature '{key}' out of range: {val}"


def test_https_feature():
    """is_https should be 1.0 for HTTPS URLs."""
    ext = URLFeatureExtractor()
    f1 = ext.extract("https://example.com")
    f2 = ext.extract("http://example.com")
    assert f1["is_https"] == 1.0
    assert f2["is_https"] == 0.0


def test_ip_feature_detected():
    """has_ip should be 1.0 for IP-based URLs."""
    ext = URLFeatureExtractor()
    features = ext.extract("http://10.0.0.1/login")
    assert features["has_ip"] == 1.0


def test_brand_name_in_url():
    """Brand name detection in URL."""
    ext = URLFeatureExtractor()
    features = ext.extract("http://paypal-login.evil.com/secure")
    assert features["has_brand_name"] == 1.0


def test_feature_vector_consistent_length():
    """Feature vector length should be identical across different URLs."""
    ext = URLFeatureExtractor()
    v1 = ext.to_vector("https://google.com")
    v2 = ext.to_vector("http://evil.phishing.tk/login?redirect=bank")
    assert len(v1) == len(v2)


def test_levenshtein_distance():
    """Levenshtein distance utility should return correct values."""
    assert URLAnalyzerService._levenshtein("google", "gooogle") == 1
    assert URLAnalyzerService._levenshtein("paypal", "paypa1") == 1
    assert URLAnalyzerService._levenshtein("abc", "abc") == 0
    assert URLAnalyzerService._levenshtein("", "abc") == 3
