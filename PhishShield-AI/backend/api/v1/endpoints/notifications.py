"""
PhishShield AI – Notification Endpoints
Test and manage notification channel configuration.
"""
import json
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.connection import get_db
from backend.models.notification import NotificationLog
from backend.models.user import User
from backend.api.v1.dependencies import get_current_user
from backend.services.notification_service import NotificationService

router = APIRouter()
_notifier = NotificationService()


class TestNotificationRequest(BaseModel):
    channel: str  # slack, teams, telegram, discord, email
    recipient: Optional[str] = None
    message: str = "This is a test notification from PhishShield AI"


class AlertRequest(BaseModel):
    title: str
    message: str
    severity: str = "high"  # low, medium, high, critical


@router.post("/test", summary="Test a notification channel")
async def test_notification(
    body: TestNotificationRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Send a test message to a configured notification channel."""
    success = await _notifier.send_test(
        channel=body.channel,
        recipient=body.recipient,
        message=body.message,
    )

    # Log the attempt
    db.add(NotificationLog(
        channel=body.channel,
        recipient=body.recipient,
        body=body.message,
        success=success,
        sent_by=current_user.id,
    ))

    return {
        "channel": body.channel,
        "success": success,
        "message": f"Test notification {'sent' if success else 'failed'} for {body.channel}",
    }


@router.post("/alert", summary="Send security alert to all configured channels")
async def send_alert(
    body: AlertRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Broadcast a security alert to all configured channels."""
    await _notifier.send_alert(body.title, body.message, body.severity)
    return {"message": "Alert dispatched to all configured channels"}


@router.get("/history", summary="Get notification history")
async def notification_history(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(NotificationLog)
        .order_by(NotificationLog.sent_at.desc())
        .offset(skip)
        .limit(limit)
    )
    return result.scalars().all()


@router.get("/channels/status", summary="Check notification channel configuration")
async def channels_status(current_user: User = Depends(get_current_user)):
    """Returns which channels are configured (without exposing secrets)."""
    from config.settings import settings
    return {
        "slack": bool(settings.slack_webhook_url),
        "teams": bool(settings.teams_webhook_url),
        "telegram": bool(settings.telegram_bot_token),
        "discord": bool(settings.discord_webhook_url),
        "email": bool(settings.smtp_user),
    }
