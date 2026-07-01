"""
PhishShield AI – URL Analysis Endpoints
Multi-vector URL risk scoring: typosquatting, homograph, redirects, threat feeds.
"""
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, AnyHttpUrl
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.connection import get_db
from backend.models.threat import URLScanResult
from backend.models.user import User
from backend.api.v1.dependencies import get_current_user
from backend.services.url_analyzer import URLAnalyzerService

router = APIRouter()
_analyzer = URLAnalyzerService()


class URLAnalysisRequest(BaseModel):
    url: str
    follow_redirects: bool = True
    check_virustotal: bool = True
    check_google_safe_browsing: bool = True
    check_phishtank: bool = True


class BulkURLRequest(BaseModel):
    urls: List[str]
    follow_redirects: bool = False


class URLAnalysisResponse(BaseModel):
    scan_id: uuid.UUID
    url: str
    domain: Optional[str]
    risk_score: float
    verdict: str
    is_phishing: bool
    is_malware: bool
    is_typosquat: bool
    is_homograph: bool
    has_redirect: bool
    redirect_chain: Optional[List[str]]
    ssl_valid: Optional[bool]
    ssl_issuer: Optional[str]
    domain_age_days: Optional[int]
    virustotal_positives: Optional[int]
    google_safe_browsing: Optional[bool]
    phishtank_match: Optional[bool]
    abuseipdb_score: Optional[int]
    features: Optional[dict]
    recommendations: List[str]


@router.post("/", response_model=URLAnalysisResponse, summary="Analyze URL for phishing/malware")
async def analyze_url(
    body: URLAnalysisRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Perform multi-vector URL risk analysis."""
    result = await _analyzer.analyze(body.url, options=body.model_dump())

    scan = URLScanResult(
        url=body.url,
        domain=result.get("domain"),
        ip_address=result.get("ip_address"),
        risk_score=result["risk_score"],
        is_phishing=result["is_phishing"],
        is_malware=result["is_malware"],
        is_typosquat=result["is_typosquat"],
        is_homograph=result["is_homograph"],
        has_redirect=result["has_redirect"],
        ssl_valid=result.get("ssl_valid"),
        ssl_issuer=result.get("ssl_issuer"),
        domain_age_days=result.get("domain_age_days"),
        virustotal_positives=result.get("virustotal_positives"),
        google_safe_browsing=result.get("google_safe_browsing"),
        phishtank_match=result.get("phishtank_match"),
        abuseipdb_score=result.get("abuseipdb_score"),
        submitted_by=current_user.id,
    )
    db.add(scan)
    await db.flush()

    verdict = "malicious" if result["risk_score"] >= 0.7 else (
        "suspicious" if result["risk_score"] >= 0.4 else "benign"
    )

    return URLAnalysisResponse(
        scan_id=scan.id,
        verdict=verdict,
        recommendations=result.get("recommendations", []),
        **{k: result.get(k) for k in URLAnalysisResponse.model_fields if k not in ("scan_id", "verdict", "recommendations")},
    )


@router.post("/bulk", summary="Bulk URL analysis (up to 50 URLs)")
async def analyze_urls_bulk(
    body: BulkURLRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if len(body.urls) > 50:
        raise HTTPException(400, "Maximum 50 URLs per bulk request")

    results = []
    for url in body.urls:
        try:
            result = await _analyzer.analyze(url, options={"follow_redirects": body.follow_redirects})
            results.append({"url": url, "risk_score": result["risk_score"], "is_phishing": result["is_phishing"]})
        except Exception as exc:
            results.append({"url": url, "error": str(exc)})

    return {"total": len(body.urls), "results": results}


@router.get("/{scan_id}", summary="Get URL scan result")
async def get_url_scan(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    from sqlalchemy import select
    result = await db.execute(select(URLScanResult).where(URLScanResult.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan
