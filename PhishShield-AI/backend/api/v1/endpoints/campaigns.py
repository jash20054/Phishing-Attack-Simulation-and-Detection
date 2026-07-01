"""
PhishShield AI – Campaign Management Endpoints
Create, manage, and track phishing awareness simulation campaigns.
"""
import uuid
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from pydantic import BaseModel, EmailStr
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.connection import get_db
from backend.models.campaign import Campaign, CampaignTarget, CampaignEvent
from backend.models.user import User
from backend.api.v1.dependencies import get_current_user, require_role
from backend.tasks.campaign_tasks import send_campaign_emails

router = APIRouter()


# ── Schemas ────────────────────────────────────────────────────────────────────
class CampaignCreate(BaseModel):
    name: str
    description: Optional[str] = None
    campaign_type: str = "email"
    template_id: Optional[str] = None
    landing_page_url: Optional[str] = None
    redirect_url: Optional[str] = None
    scheduled_at: Optional[datetime] = None
    track_opens: bool = True
    track_clicks: bool = True
    track_credentials: bool = True


class CampaignResponse(BaseModel):
    id: uuid.UUID
    name: str
    status: str
    campaign_type: str
    created_at: datetime
    target_count: Optional[int] = 0
    opened_count: Optional[int] = 0
    clicked_count: Optional[int] = 0

    class Config:
        from_attributes = True


class TargetCreate(BaseModel):
    email: EmailStr
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    department: Optional[str] = None


class CampaignStatsResponse(BaseModel):
    total_targets: int
    emails_sent: int
    emails_opened: int
    links_clicked: int
    credentials_submitted: int
    reported_phishing: int
    open_rate: float
    click_rate: float
    report_rate: float


# ── Endpoints ─────────────────────────────────────────────────────────────────
@router.post("/", response_model=CampaignResponse, status_code=201, summary="Create campaign")
async def create_campaign(
    body: CampaignCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    campaign = Campaign(**body.model_dump(), created_by=current_user.id)
    db.add(campaign)
    await db.flush()
    return CampaignResponse(
        id=campaign.id,
        name=campaign.name,
        status=campaign.status,
        campaign_type=campaign.campaign_type,
        created_at=campaign.created_at,
    )


@router.get("/", response_model=List[CampaignResponse], summary="List campaigns")
async def list_campaigns(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, le=100),
    status_filter: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    q = select(Campaign).where(Campaign.created_by == current_user.id)
    if status_filter:
        q = q.where(Campaign.status == status_filter)
    result = await db.execute(q.order_by(Campaign.created_at.desc()).offset(skip).limit(limit))
    campaigns = result.scalars().all()
    output = []
    for c in campaigns:
        count_result = await db.execute(
            select(func.count()).select_from(CampaignTarget).where(CampaignTarget.campaign_id == c.id)
        )
        target_count = count_result.scalar() or 0
        output.append(CampaignResponse(
            id=c.id, name=c.name, status=c.status,
            campaign_type=c.campaign_type, created_at=c.created_at,
            target_count=target_count,
        ))
    return output


@router.get("/{campaign_id}", summary="Get campaign details")
async def get_campaign(
    campaign_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Campaign).where(Campaign.id == campaign_id))
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(404, "Campaign not found")
    return campaign


@router.post("/{campaign_id}/targets", status_code=201, summary="Add targets to campaign")
async def add_targets(
    campaign_id: uuid.UUID,
    targets: List[TargetCreate],
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Campaign).where(Campaign.id == campaign_id))
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(404, "Campaign not found")
    if campaign.created_by != current_user.id:
        raise HTTPException(403, "Not authorized")

    added = []
    for t in targets:
        target = CampaignTarget(campaign_id=campaign_id, **t.model_dump())
        db.add(target)
        added.append(target.email)

    return {"added": len(added), "targets": added}


@router.post("/{campaign_id}/launch", summary="Launch campaign")
async def launch_campaign(
    campaign_id: uuid.UUID,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Campaign).where(Campaign.id == campaign_id))
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(404, "Campaign not found")
    if campaign.status not in ("draft", "scheduled"):
        raise HTTPException(400, f"Cannot launch campaign in '{campaign.status}' status")

    campaign.status = "active"
    campaign.started_at = datetime.utcnow()
    background_tasks.add_task(send_campaign_emails, str(campaign_id))
    return {"message": "Campaign launched", "campaign_id": str(campaign_id)}


@router.get("/{campaign_id}/stats", response_model=CampaignStatsResponse, summary="Campaign statistics")
async def campaign_stats(
    campaign_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    q = select(CampaignTarget).where(CampaignTarget.campaign_id == campaign_id)
    result = await db.execute(q)
    targets = result.scalars().all()
    total = len(targets)
    if total == 0:
        return CampaignStatsResponse(
            total_targets=0, emails_sent=0, emails_opened=0,
            links_clicked=0, credentials_submitted=0, reported_phishing=0,
            open_rate=0, click_rate=0, report_rate=0
        )

    sent = sum(1 for t in targets if t.email_sent)
    opened = sum(1 for t in targets if t.email_opened)
    clicked = sum(1 for t in targets if t.link_clicked)
    creds = sum(1 for t in targets if t.credentials_submitted)
    reported = sum(1 for t in targets if t.reported_phishing)

    return CampaignStatsResponse(
        total_targets=total,
        emails_sent=sent,
        emails_opened=opened,
        links_clicked=clicked,
        credentials_submitted=creds,
        reported_phishing=reported,
        open_rate=round(opened / sent * 100, 2) if sent else 0,
        click_rate=round(clicked / sent * 100, 2) if sent else 0,
        report_rate=round(reported / sent * 100, 2) if sent else 0,
    )


@router.delete("/{campaign_id}", status_code=204, summary="Delete campaign")
async def delete_campaign(
    campaign_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Campaign).where(Campaign.id == campaign_id))
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(404, "Campaign not found")
    if campaign.status == "active":
        raise HTTPException(400, "Cannot delete active campaign. Cancel first.")
    await db.delete(campaign)
