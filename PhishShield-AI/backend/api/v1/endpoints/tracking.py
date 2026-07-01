"""
PhishShield AI – Campaign Tracking Endpoints
Handles pixel tracking (email opens) and link click tracking for simulations.
These endpoints are hit by targets during a campaign — no auth required.
"""
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.connection import get_db
from backend.models.campaign import CampaignTarget, CampaignEvent

logger = logging.getLogger(__name__)
router = APIRouter()

# 1x1 transparent GIF used as a tracking pixel
_TRACKING_PIXEL = bytes([
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00,
    0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
    0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
])


@router.get("/open/{token}", summary="Email open tracking pixel (no auth)")
async def track_open(
    token: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Called when a target opens a phishing simulation email (via tracking pixel).
    Records the open event and returns a 1x1 transparent GIF.
    """
    result = await db.execute(
        select(CampaignTarget).where(CampaignTarget.tracking_token == token)
    )
    target = result.scalar_one_or_none()

    if target and not target.email_opened:
        target.email_opened = True
        target.opened_at = datetime.now(tz=timezone.utc)
        db.add(CampaignEvent(
            campaign_id=target.campaign_id,
            target_id=target.id,
            event_type="opened",
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        ))
        await db.commit()
        logger.info("Email opened: token=%s ip=%s",
                    token[:8], request.client.host if request.client else "unknown")

    return Response(
        content=_TRACKING_PIXEL,
        media_type="image/gif",
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "Expires": "0",
        },
    )


@router.get("/click/{token}", summary="Link click tracking (no auth)")
async def track_click(
    token: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Called when a target clicks the link in a phishing simulation email.
    Records the click event and redirects to the awareness training landing page.
    """
    from config.settings import settings

    result = await db.execute(
        select(CampaignTarget).where(CampaignTarget.tracking_token == token)
    )
    target = result.scalar_one_or_none()

    redirect_url = f"{settings.frontend_url}/awareness"

    if target:
        if not target.link_clicked:
            target.link_clicked = True
            target.clicked_at = datetime.now(tz=timezone.utc)
            db.add(CampaignEvent(
                campaign_id=target.campaign_id,
                target_id=target.id,
                event_type="clicked",
                ip_address=request.client.host if request.client else None,
                user_agent=request.headers.get("user-agent"),
            ))
            await db.commit()
            logger.info("Link clicked: token=%s ip=%s",
                        token[:8], request.client.host if request.client else "unknown")

        # Use campaign's redirect URL if set
        from sqlalchemy import select as sql_select
        from backend.models.campaign import Campaign
        camp_result = await db.execute(sql_select(Campaign).where(Campaign.id == target.campaign_id))
        campaign = camp_result.scalar_one_or_none()
        if campaign and campaign.redirect_url:
            redirect_url = campaign.redirect_url

    return RedirectResponse(url=redirect_url, status_code=302)


@router.post("/submit/{token}", summary="Credential submission tracking (no auth)")
async def track_credential_submit(
    token: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Called when a target submits credentials on the fake landing page.
    Records the submission — credentials are NOT stored; only the event is logged.
    """
    result = await db.execute(
        select(CampaignTarget).where(CampaignTarget.tracking_token == token)
    )
    target = result.scalar_one_or_none()

    if target and not target.credentials_submitted:
        target.credentials_submitted = True
        db.add(CampaignEvent(
            campaign_id=target.campaign_id,
            target_id=target.id,
            event_type="submitted",
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            details='{"note": "credential submission detected - data NOT stored"}',
        ))
        await db.commit()
        logger.warning("Credentials submitted: token=%s — awareness training triggered", token[:8])

    return {"message": "This was a phishing simulation. Please complete your security awareness training."}


@router.post("/report/{token}", summary="Phishing report by employee (no auth)")
async def track_report(
    token: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Called when a target correctly identifies and reports the phishing email.
    This is the desired outcome — increases awareness score.
    """
    result = await db.execute(
        select(CampaignTarget).where(CampaignTarget.tracking_token == token)
    )
    target = result.scalar_one_or_none()

    if target and not target.reported_phishing:
        target.reported_phishing = True
        db.add(CampaignEvent(
            campaign_id=target.campaign_id,
            target_id=target.id,
            event_type="reported",
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        ))
        await db.commit()
        logger.info("Phishing reported correctly: token=%s", token[:8])

    return {"message": "Thank you for reporting! This was a phishing simulation. Great security awareness!"}
