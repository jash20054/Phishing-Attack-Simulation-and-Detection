"""
PhishShield AI – Threat Intelligence Service Tests
Tests verdict logic and scoring without requiring live API keys.
"""
import pytest
from backend.services.threat_intel import ThreatIntelService


@pytest.fixture
def ti():
    return ThreatIntelService()


def test_verdict_malicious(ti):
    assert ti._verdict(0.8) == "malicious"


def test_verdict_suspicious(ti):
    assert ti._verdict(0.5) == "suspicious"


def test_verdict_low_risk(ti):
    assert ti._verdict(0.1) == "low_risk"


def test_verdict_benign(ti):
    assert ti._verdict(0.0) == "benign"


@pytest.mark.asyncio
async def test_lookup_url_no_keys(ti):
    """Without API keys configured, lookup returns benign result gracefully."""
    result = await ti.lookup_url("https://example.com")
    assert result["indicator"] == "https://example.com"
    assert result["indicator_type"] == "url"
    assert 0.0 <= result["risk_score"] <= 1.0
    assert "verdict" in result


@pytest.mark.asyncio
async def test_lookup_domain_no_keys(ti):
    """Domain lookup without API keys returns structured result."""
    result = await ti.lookup_domain("example.com")
    assert result["indicator"] == "example.com"
    assert result["indicator_type"] == "domain"


@pytest.mark.asyncio
async def test_lookup_ip_no_keys(ti):
    """IP lookup without API keys returns structured result."""
    result = await ti.lookup_ip("1.2.3.4")
    assert result["indicator"] == "1.2.3.4"
    assert result["indicator_type"] == "ip"


@pytest.mark.asyncio
async def test_lookup_hash_no_keys(ti):
    """Hash lookup without API keys returns structured result."""
    sha256 = "a" * 64
    result = await ti.lookup_hash(sha256)
    assert result["indicator"] == sha256
    assert result["indicator_type"] == "hash"


@pytest.mark.asyncio
async def test_get_summary_structure(ti):
    """Summary returns configured feeds list."""
    summary = await ti.get_summary()
    assert "configured_feeds" in summary
    assert isinstance(summary["configured_feeds"], list)
    assert summary["status"] == "operational"
