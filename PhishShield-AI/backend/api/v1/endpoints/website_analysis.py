"""
PhishShield AI – Fake Website Detection Endpoints
Analyzes websites for brand impersonation, fake login forms, and visual cloning.
"""
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.connection import get_db
from backend.models.user import User
from backend.api.v1.dependencies import get_current_user
from backend.services.website_detector import WebsiteDetectorService

router = APIRouter()
_detector = WebsiteDetectorService()


class WebsiteAnalysisRequest(BaseModel):
    url: str
    take_screenshot: bool = False


class HTMLAnalysisRequest(BaseModel):
    html: str
    source_url: Optional[str] = ""


class WebsiteAnalysisResponse(BaseModel):
    url: str
    domain: str
    risk_score: float
    is_phishing: bool
    detected_brand: Optional[str]
    attack_type: Optional[str]
    has_login_form: bool
    has_credential_harvesting: bool
    has_suspicious_js: bool
    has_hidden_forms: bool
    has_external_scripts: bool
    has_iframe_abuse: bool
    impersonation_confidence: float
    indicators: list
    recommendations: list


@router.post("/url", response_model=WebsiteAnalysisResponse, summary="Analyze website URL for phishing")
async def analyze_website_url(
    body: WebsiteAnalysisRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Fetch and analyze a website for brand impersonation, fake login forms,
    credential harvesting pages, and suspicious JavaScript.
    """
    result = await _detector.analyze_url(body.url)
    return WebsiteAnalysisResponse(**result)


@router.post("/html", response_model=WebsiteAnalysisResponse, summary="Analyze pasted HTML for phishing")
async def analyze_website_html(
    body: HTMLAnalysisRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Analyze provided HTML source code directly without fetching the URL.
    Useful for offline or sandboxed analysis.
    """
    if len(body.html) > 5_000_000:  # 5 MB limit
        raise HTTPException(413, "HTML too large (max 5 MB)")
    result = await _detector.analyze_html(body.html, body.source_url or "")
    return WebsiteAnalysisResponse(**result)


@router.post("/upload", response_model=WebsiteAnalysisResponse, summary="Upload HTML file for analysis")
async def analyze_uploaded_html(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
):
    """Upload an HTML file for offline phishing analysis."""
    if not file.filename or not file.filename.endswith((".html", ".htm")):
        raise HTTPException(400, "Only .html/.htm files are accepted")

    content = await file.read()
    if len(content) > 5_000_000:
        raise HTTPException(413, "File too large (max 5 MB)")

    html = content.decode("utf-8", errors="replace")
    result = await _detector.analyze_html(html, "")
    return WebsiteAnalysisResponse(**result)
