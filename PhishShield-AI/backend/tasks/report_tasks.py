"""
PhishShield AI – Report Celery Tasks
Background generation of PDF/Excel/CSV reports, scheduled and on-demand.
"""
import asyncio
import logging
import os
from datetime import datetime, timedelta, timezone

from backend.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)

REPORTS_OUTPUT_DIR = os.path.join("reports", "generated")


@celery_app.task(
    name="backend.tasks.report_tasks.generate_campaign_report",
    bind=True,
    max_retries=2,
)
def generate_campaign_report(self, campaign_id: str, format: str = "pdf", user_id: str = None):
    """
    Background task: generate a campaign report in the requested format.

    Args:
        campaign_id: UUID string of the campaign
        format: "pdf", "excel", or "csv"
        user_id: UUID string of requesting user (for audit trail)
    """
    logger.info("Generating %s report for campaign %s", format, campaign_id)
    try:
        result = asyncio.run(_generate_campaign_report_async(campaign_id, format))
        logger.info("Report generated: %s bytes", len(result) if result else 0)
        return {"status": "completed", "campaign_id": campaign_id, "format": format, "size": len(result) if result else 0}
    except Exception as exc:
        logger.error("Report generation failed: %s", exc)
        raise self.retry(exc=exc, countdown=30)


@celery_app.task(
    name="backend.tasks.report_tasks.generate_threat_summary",
    bind=True,
)
def generate_threat_summary(self, days: int = 30):
    """Generate a threat intelligence summary report (scheduled daily)."""
    logger.info("Generating threat summary for last %d days", days)
    try:
        asyncio.run(_generate_threat_summary_async(days))
        return {"status": "completed", "days": days}
    except Exception as exc:
        logger.error("Threat summary generation failed: %s", exc)
        raise self.retry(exc=exc, countdown=60)


@celery_app.task(name="backend.tasks.report_tasks.schedule_daily_summary")
def schedule_daily_summary():
    """Celery beat task: generate and send daily threat summary every morning."""
    logger.info("Running scheduled daily threat summary")
    asyncio.run(_send_daily_summary_async())


async def _generate_campaign_report_async(campaign_id: str, format: str) -> bytes:
    """Async implementation for campaign report generation."""
    from backend.database.connection import _session_factory
    from backend.models.campaign import Campaign
    from backend.services.report_generator import ReportGeneratorService
    from sqlalchemy import select

    if not _session_factory:
        logger.warning("DB session not available for report task")
        return b""

    async with _session_factory() as db:
        result = await db.execute(select(Campaign).where(Campaign.id == campaign_id))
        campaign = result.scalar_one_or_none()
        if not campaign:
            logger.error("Campaign not found: %s", campaign_id)
            return b""

        generator = ReportGeneratorService()
        if format == "pdf":
            return await generator.campaign_pdf(campaign, db)
        elif format == "excel":
            return await generator.campaign_excel(campaign, db)
        elif format == "csv":
            return await generator.campaign_csv(campaign, db)
        return b""


async def _generate_threat_summary_async(days: int) -> bytes:
    """Async implementation for threat summary generation."""
    from backend.database.connection import _session_factory
    from backend.services.report_generator import ReportGeneratorService

    if not _session_factory:
        return b""

    since = datetime.now(tz=timezone.utc) - timedelta(days=days)
    async with _session_factory() as db:
        generator = ReportGeneratorService()
        return await generator.threat_summary_pdf(since, db)


async def _send_daily_summary_async():
    """Generate and dispatch daily summary notifications."""
    from backend.services.notification_service import NotificationService

    notifier = NotificationService()
    await notifier.send_alert(
        title="PhishShield AI – Daily Threat Summary",
        message=f"Daily security summary for {datetime.now(tz=timezone.utc).strftime('%Y-%m-%d')}. "
                "Check the dashboard for detailed statistics.",
        severity="low",
    )
    logger.info("Daily summary notification dispatched")
