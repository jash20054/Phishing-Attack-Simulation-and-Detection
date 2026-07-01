"""
PhishShield AI – Dashboard & Analytics Endpoints
Real-time SOC metrics, heatmaps, and trend data.
"""
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.connection import get_db
from backend.models.campaign import Campaign, CampaignTarget, CampaignEvent
from backend.models.threat import URLScanResult, EmailScanResult
from backend.models.attachment import AttachmentScan
from backend.models.user import User
from backend.api.v1.dependencies import get_current_user

router = APIRouter()


@router.get("/overview", summary="SOC dashboard overview metrics")
async def dashboard_overview(
    days: int = Query(30, ge=1, le=365),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Returns key metrics for the SOC dashboard overview cards."""
    since = datetime.utcnow() - timedelta(days=days)

    # Campaign counts
    campaigns_total = await db.scalar(select(func.count()).select_from(Campaign))
    campaigns_active = await db.scalar(
        select(func.count()).select_from(Campaign).where(Campaign.status == "active")
    )

    # Email scans
    email_scans = await db.scalar(
        select(func.count()).select_from(EmailScanResult).where(EmailScanResult.scanned_at >= since)
    )
    email_phishing = await db.scalar(
        select(func.count()).select_from(EmailScanResult).where(
            EmailScanResult.scanned_at >= since, EmailScanResult.is_phishing == True
        )
    )

    # URL scans
    url_scans = await db.scalar(
        select(func.count()).select_from(URLScanResult).where(URLScanResult.scanned_at >= since)
    )
    url_malicious = await db.scalar(
        select(func.count()).select_from(URLScanResult).where(
            URLScanResult.scanned_at >= since, URLScanResult.is_phishing == True
        )
    )

    # Attachment scans
    att_scans = await db.scalar(
        select(func.count()).select_from(AttachmentScan).where(AttachmentScan.scanned_at >= since)
    )
    att_malicious = await db.scalar(
        select(func.count()).select_from(AttachmentScan).where(
            AttachmentScan.scanned_at >= since, AttachmentScan.is_malicious == True
        )
    )

    return {
        "period_days": days,
        "campaigns": {"total": campaigns_total, "active": campaigns_active},
        "email_analysis": {
            "total": email_scans,
            "phishing_detected": email_phishing,
            "detection_rate": round(email_phishing / email_scans * 100, 1) if email_scans else 0,
        },
        "url_analysis": {
            "total": url_scans,
            "malicious_detected": url_malicious,
            "detection_rate": round(url_malicious / url_scans * 100, 1) if url_scans else 0,
        },
        "attachment_analysis": {
            "total": att_scans,
            "malicious_detected": att_malicious,
            "detection_rate": round(att_malicious / att_scans * 100, 1) if att_scans else 0,
        },
    }


@router.get("/trends", summary="Detection trend data for charts")
async def detection_trends(
    days: int = Query(30, ge=7, le=365),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Returns daily detection counts for trend charts."""
    since = datetime.utcnow() - timedelta(days=days)
    # Daily email phishing detections
    result = await db.execute(
        select(
            func.date(EmailScanResult.scanned_at).label("date"),
            func.count().label("total"),
            func.sum(func.cast(EmailScanResult.is_phishing, __import__("sqlalchemy").Integer)).label("phishing"),
        )
        .where(EmailScanResult.scanned_at >= since)
        .group_by(func.date(EmailScanResult.scanned_at))
        .order_by(func.date(EmailScanResult.scanned_at))
    )
    rows = result.fetchall()
    return {
        "period_days": days,
        "email_trends": [
            {"date": str(r.date), "total": r.total, "phishing": r.phishing or 0}
            for r in rows
        ],
    }


@router.get("/campaign-heatmap", summary="Campaign click/open heatmap by hour/day")
async def campaign_heatmap(
    campaign_id: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Returns click/open counts grouped by hour-of-day for heatmap visualization."""
    q = select(
        func.extract("dow", CampaignEvent.occurred_at).label("day_of_week"),
        func.extract("hour", CampaignEvent.occurred_at).label("hour"),
        func.count().label("count"),
        CampaignEvent.event_type,
    ).group_by("day_of_week", "hour", CampaignEvent.event_type)

    if campaign_id:
        q = q.where(CampaignEvent.campaign_id == campaign_id)

    result = await db.execute(q)
    rows = result.fetchall()
    return {
        "heatmap": [
            {
                "day": int(r.day_of_week),
                "hour": int(r.hour),
                "count": r.count,
                "event_type": r.event_type,
            }
            for r in rows
        ]
    }


@router.get("/risk-distribution", summary="Risk score distribution histogram")
async def risk_distribution(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Returns risk score bucket counts across all scan types."""
    buckets = [(0.0, 0.2), (0.2, 0.4), (0.4, 0.6), (0.6, 0.8), (0.8, 1.0)]
    labels = ["Very Low", "Low", "Medium", "High", "Critical"]

    async def count_bucket(model, low, high):
        return await db.scalar(
            select(func.count()).select_from(model).where(
                model.risk_score >= low, model.risk_score < high
            )
        ) or 0

    distribution = []
    for (low, high), label in zip(buckets, labels):
        distribution.append({
            "label": label,
            "range": f"{low:.1f}–{high:.1f}",
            "email": await count_bucket(EmailScanResult, low, high),
            "url": await count_bucket(URLScanResult, low, high),
            "attachment": await count_bucket(AttachmentScan, low, high),
        })

    return {"distribution": distribution}
