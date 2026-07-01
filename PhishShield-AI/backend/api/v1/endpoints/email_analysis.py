"""
PhishShield AI – Email Analysis Endpoints
Submit raw email content for AI-powered phishing detection.
"""
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.connection import get_db
from backend.models.threat import EmailScanResult
from backend.models.user import User
from backend.api.v1.dependencies import get_current_user
from backend.services.email_analyzer import EmailAnalyzerService

router = APIRouter()
_analyzer = EmailAnalyzerService()


class EmailAnalysisRequest(BaseModel):
    subject: Optional[str] = None
    sender: Optional[str] = None
    recipient: Optional[str] = None
    body_html: Optional[str] = None
    body_text: Optional[str] = None
    headers: Optional[dict] = None


class EmailAnalysisResponse(BaseModel):
    scan_id: uuid.UUID
    risk_score: float
    verdict: str
    is_phishing: bool
    is_bec: bool
    spf_pass: Optional[bool]
    dkim_pass: Optional[bool]
    dmarc_pass: Optional[bool]
    has_suspicious_links: bool
    has_suspicious_attachment: bool
    urgency_score: Optional[float]
    impersonation_target: Optional[str]
    entities: dict
    recommendations: list


@router.post("/", response_model=EmailAnalysisResponse, summary="Analyze email for phishing")
async def analyze_email(
    body: EmailAnalysisRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Submit email content for AI-powered phishing analysis.
    Returns risk score, verdict, and detailed findings.
    """
    result = await _analyzer.analyze(body.model_dump())

    record = EmailScanResult(
        subject=body.subject,
        sender=body.sender,
        recipient=body.recipient,
        sender_domain=body.sender.split("@")[-1] if body.sender and "@" in body.sender else None,
        risk_score=result["risk_score"],
        is_phishing=result["is_phishing"],
        is_bec=result["is_bec"],
        spf_pass=result.get("spf_pass"),
        dkim_pass=result.get("dkim_pass"),
        dmarc_pass=result.get("dmarc_pass"),
        has_suspicious_links=result.get("has_suspicious_links", False),
        has_suspicious_attachment=result.get("has_suspicious_attachment", False),
        urgency_score=result.get("urgency_score"),
        impersonation_target=result.get("impersonation_target"),
        submitted_by=current_user.id,
    )
    db.add(record)
    await db.flush()

    return EmailAnalysisResponse(
        scan_id=record.id,
        **result,
    )


@router.post("/upload", response_model=EmailAnalysisResponse, summary="Upload .eml file for analysis")
async def analyze_eml_file(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Upload a raw .eml file for phishing analysis."""
    if not file.filename or not file.filename.endswith(".eml"):
        raise HTTPException(400, "Only .eml files are accepted")

    content = await file.read()
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(413, "File too large (max 10 MB)")

    parsed = await _analyzer.parse_eml(content)
    result = await _analyzer.analyze(parsed)

    record = EmailScanResult(
        subject=parsed.get("subject"),
        sender=parsed.get("sender"),
        recipient=parsed.get("recipient"),
        risk_score=result["risk_score"],
        is_phishing=result["is_phishing"],
        is_bec=result["is_bec"],
        submitted_by=current_user.id,
    )
    db.add(record)
    await db.flush()

    return EmailAnalysisResponse(scan_id=record.id, **result)


@router.get("/{scan_id}", summary="Get email scan result by ID")
async def get_email_scan(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    from sqlalchemy import select
    result = await db.execute(select(EmailScanResult).where(EmailScanResult.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan
