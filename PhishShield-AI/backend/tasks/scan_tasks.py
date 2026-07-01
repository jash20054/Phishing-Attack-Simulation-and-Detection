"""
PhishShield AI – Scan Celery Tasks
Background tasks: URL batch scanning, feed refresh, database cleanup.
"""
import asyncio
import logging
from datetime import datetime, timedelta, timezone

from backend.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)


@celery_app.task(name="backend.tasks.scan_tasks.cleanup_old_scans")
def cleanup_old_scans(days: int = 90):
    """Remove scan records older than `days` days."""
    logger.info("Running cleanup for scans older than %d days", days)
    asyncio.run(_cleanup_old_scans_async(days))


@celery_app.task(name="backend.tasks.scan_tasks.refresh_threat_feeds")
def refresh_threat_feeds():
    """Refresh cached threat intelligence data from external feeds."""
    logger.info("Refreshing threat intelligence feeds")
    asyncio.run(_refresh_feeds_async())


@celery_app.task(bind=True, max_retries=2)
def scan_url_async(self, url: str, user_id: str = None):
    """Async URL scan triggered via task queue."""
    logger.info("Async URL scan: %s", url)
    return asyncio.run(_scan_url(url, user_id))


async def _cleanup_old_scans_async(days: int):
    from backend.database.connection import _session_factory
    from backend.models.threat import URLScanResult, EmailScanResult
    from backend.models.attachment import AttachmentScan
    from sqlalchemy import delete

    if not _session_factory:
        return

    cutoff = datetime.now(tz=timezone.utc) - timedelta(days=days)
    async with _session_factory() as db:
        for model in (URLScanResult, EmailScanResult, AttachmentScan):
            result = await db.execute(
                delete(model).where(model.scanned_at < cutoff)
            )
            logger.info("Deleted %d old %s records", result.rowcount, model.__tablename__)
        await db.commit()


async def _refresh_feeds_async():
    """Placeholder for feed cache refresh logic."""
    from backend.services.threat_intel import ThreatIntelService
    ti = ThreatIntelService()
    summary = await ti.get_summary()
    logger.info("Threat feed status: %s", summary)


async def _scan_url(url: str, user_id: str = None):
    from backend.services.url_analyzer import URLAnalyzerService
    analyzer = URLAnalyzerService()
    return await analyzer.analyze(url)
