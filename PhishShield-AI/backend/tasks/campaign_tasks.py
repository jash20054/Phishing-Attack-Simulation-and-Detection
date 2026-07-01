"""
PhishShield AI – Campaign Celery Tasks
Background tasks for sending phishing simulation emails.
"""
import asyncio
import logging
import smtplib
import uuid
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from backend.tasks.celery_app import celery_app
from config.settings import settings

logger = logging.getLogger(__name__)


@celery_app.task(bind=True, max_retries=3, default_retry_delay=60)
def send_campaign_emails(self, campaign_id: str):
    """
    Background task: send phishing simulation emails to all campaign targets.
    Called when a campaign is launched.
    """
    logger.info("Starting email dispatch for campaign: %s", campaign_id)
    try:
        asyncio.run(_send_campaign_emails_async(campaign_id))
    except Exception as exc:
        logger.error("Campaign email dispatch failed: %s", exc)
        raise self.retry(exc=exc)


async def _send_campaign_emails_async(campaign_id: str):
    """Async implementation of campaign email sending."""
    from backend.database.connection import _session_factory
    from backend.models.campaign import Campaign, CampaignTarget, CampaignEvent
    from sqlalchemy import select

    if not _session_factory:
        logger.error("Database session factory not initialized")
        return

    async with _session_factory() as db:
        result = await db.execute(select(Campaign).where(Campaign.id == campaign_id))
        campaign = result.scalar_one_or_none()
        if not campaign:
            logger.error("Campaign not found: %s", campaign_id)
            return

        targets_result = await db.execute(
            select(CampaignTarget).where(
                CampaignTarget.campaign_id == campaign_id,
                CampaignTarget.email_sent == False,
            )
        )
        targets = targets_result.scalars().all()
        logger.info("Sending to %d targets for campaign %s", len(targets), campaign_id)

        for target in targets:
            try:
                await _send_simulation_email(campaign, target)
                target.email_sent = True
                target.sent_at = datetime.now(tz=timezone.utc)

                db.add(CampaignEvent(
                    campaign_id=campaign.id,
                    target_id=target.id,
                    event_type="sent",
                ))
            except Exception as exc:
                logger.warning("Failed to send to %s: %s", target.email, exc)

        await db.commit()
        logger.info("Campaign %s dispatch complete", campaign_id)


async def _send_simulation_email(campaign, target):
    """Send a single simulation email to a target."""
    if not settings.smtp_user or not settings.smtp_password:
        logger.debug("SMTP not configured – simulating send for %s", target.email)
        return  # Simulate success in dev mode

    tracking_pixel = (
        f'<img src="{settings.frontend_url}/api/v1/track/open/{target.tracking_token}" '
        f'width="1" height="1" />'
    )
    tracked_link = f"{settings.frontend_url}/api/v1/track/click/{target.tracking_token}"

    body_html = f"""
    <html><body>
    <p>Dear {target.first_name or 'User'},</p>
    <p>This is a <strong>security awareness simulation</strong> email from your IT department.</p>
    <p><a href="{tracked_link}">Click here to verify your account</a></p>
    <p>If you clicked the link above, please complete the security awareness training at your portal.</p>
    {tracking_pixel}
    </body></html>
    """

    msg = MIMEMultipart("alternative")
    msg["Subject"] = campaign.name
    msg["From"] = settings.email_from
    msg["To"] = target.email
    msg.attach(MIMEText(body_html, "html"))

    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _smtp_send, msg, target.email)


def _smtp_send(msg: MIMEMultipart, to: str):
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port) as smtp:
        smtp.ehlo()
        smtp.starttls()
        smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.sendmail(settings.email_from, [to], msg.as_string())
