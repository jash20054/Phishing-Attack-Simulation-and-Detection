"""
PhishShield AI – Report Generation Endpoints
Export campaign and threat analysis reports as PDF, Excel, or CSV.
"""
import uuid
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.connection import get_db
from backend.models.campaign import Campaign
from backend.models.user import User
from backend.api.v1.dependencies import get_current_user
from backend.services.report_generator import ReportGeneratorService

router = APIRouter()
_generator = ReportGeneratorService()


@router.get("/campaign/{campaign_id}/pdf", summary="Export campaign report as PDF")
async def export_campaign_pdf(
    campaign_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Campaign).where(Campaign.id == campaign_id))
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(404, "Campaign not found")

    pdf_bytes = await _generator.campaign_pdf(campaign, db)
    return StreamingResponse(
        iter([pdf_bytes]),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=campaign_{campaign_id}.pdf"},
    )


@router.get("/campaign/{campaign_id}/excel", summary="Export campaign report as Excel")
async def export_campaign_excel(
    campaign_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Campaign).where(Campaign.id == campaign_id))
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(404, "Campaign not found")

    excel_bytes = await _generator.campaign_excel(campaign, db)
    return StreamingResponse(
        iter([excel_bytes]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename=campaign_{campaign_id}.xlsx"},
    )


@router.get("/campaign/{campaign_id}/csv", summary="Export campaign targets as CSV")
async def export_campaign_csv(
    campaign_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Campaign).where(Campaign.id == campaign_id))
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(404, "Campaign not found")

    csv_bytes = await _generator.campaign_csv(campaign, db)
    return StreamingResponse(
        iter([csv_bytes]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=campaign_{campaign_id}_targets.csv"},
    )


@router.get("/threat-summary/pdf", summary="Export threat analysis summary report as PDF")
async def export_threat_summary_pdf(
    days: int = Query(30, ge=1, le=365),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    since = datetime.utcnow() - timedelta(days=days)
    pdf_bytes = await _generator.threat_summary_pdf(since, db)
    return StreamingResponse(
        iter([pdf_bytes]),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=threat_summary_{days}d.pdf"},
    )
