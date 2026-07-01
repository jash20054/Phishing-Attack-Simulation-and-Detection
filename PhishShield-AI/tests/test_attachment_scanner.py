"""
PhishShield AI – Attachment Scanner Unit Tests
"""
import io
import zipfile
import pytest
from backend.services.attachment_scanner import AttachmentScannerService


@pytest.fixture
def scanner():
    return AttachmentScannerService()


def make_zip_with_content(filename: str, content: bytes) -> bytes:
    """Helper: create a ZIP archive in memory with a single file."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(filename, content)
    return buf.getvalue()


# ── Macro detection ───────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_macro_detection_in_raw_bytes(scanner):
    """AutoOpen VBA macro pattern triggers macro detection."""
    content = b"Sub AutoOpen()\n  CreateObject(\"WScript.Shell\").Run \"cmd /c calc\"\nEnd Sub"
    result = await scanner.scan(content, "evil.doc")
    assert result["has_macros"] is True
    assert result["risk_score"] > 0.0


@pytest.mark.asyncio
async def test_macro_detection_in_zip(scanner):
    """Macro pattern inside a ZIP (Office Open XML) is detected."""
    macro_content = b"Sub Document_Open()\n  Shell \"powershell -enc abc\"\nEnd Sub"
    zip_content = make_zip_with_content("word/vba/Module1.bas", macro_content)
    result = await scanner.scan(zip_content, "report.docx")
    # Should detect macro keywords from zip contents
    assert result["has_macros"] is True


@pytest.mark.asyncio
async def test_clean_text_file_scores_zero(scanner):
    """A plain text file with no indicators should score 0."""
    content = b"Hello, this is a regular meeting agenda for next Tuesday."
    result = await scanner.scan(content, "agenda.txt")
    assert result["is_malicious"] is False
    assert result["has_macros"] is False
    assert result["has_obfuscation"] is False


# ── Obfuscation detection ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_obfuscation_base64(scanner):
    """Base64 encoding marker should trigger obfuscation detection."""
    content = b"var x = Base64.decode('SGVsbG8gV29ybGQ='); eval(x);"
    result = await scanner.scan(content, "script.js")
    assert result["has_obfuscation"] is True


@pytest.mark.asyncio
async def test_obfuscation_eval(scanner):
    """eval() in script content should trigger obfuscation detection."""
    content = b"eval(String.fromCharCode(72,101,108,108,111));"
    result = await scanner.scan(content, "payload.js")
    assert result["has_obfuscation"] is True


# ── URL extraction ────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_url_extraction(scanner):
    """Embedded URLs should be extracted from file content."""
    content = b"Please visit https://malicious-site.tk/payload and https://evil.com/install"
    result = await scanner.scan(content, "document.txt")
    assert result["has_embedded_url"] is True
    assert len(result["extracted_urls"]) == 2
    assert "https://malicious-site.tk/payload" in result["extracted_urls"]


@pytest.mark.asyncio
async def test_no_url_in_clean_content(scanner):
    """Content without URLs should not have embedded URL flag set."""
    content = b"This document contains no hyperlinks whatsoever."
    result = await scanner.scan(content, "clean.txt")
    assert result["has_embedded_url"] is False
    assert result["extracted_urls"] == []


# ── Scoring ───────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_multiple_indicators_increase_score(scanner):
    """Multiple indicators should result in a higher combined risk score."""
    # Macros + obfuscation + URLs
    content = (
        b"Sub AutoOpen()\n"
        b"eval(Base64.decode('abc'));\n"
        b"Shell 'cmd /c powershell'\n"
        b"http://evil.phishing.tk/payload\n"
    )
    result = await scanner.scan(content, "combined.doc")
    assert result["risk_score"] > 0.3


@pytest.mark.asyncio
async def test_risk_score_bounded(scanner):
    """Risk score must always be in [0, 1]."""
    content = b"AutoOpen AutoExec Shell CreateObject powershell Base64 eval http://evil.com " * 20
    result = await scanner.scan(content, "maxrisk.doc")
    assert 0.0 <= result["risk_score"] <= 1.0
