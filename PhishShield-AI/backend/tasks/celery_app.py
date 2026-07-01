"""
PhishShield AI – Celery Application
Async task queue for background processing: email sending, scanning, reporting.
"""
from celery import Celery
from celery.schedules import crontab
from config.settings import settings

celery_app = Celery(
    "phishshield",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=[
        "backend.tasks.campaign_tasks",
        "backend.tasks.scan_tasks",
        "backend.tasks.report_tasks",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=settings.celery_max_tasks_per_child if hasattr(settings, "celery_max_tasks_per_child") else 100,
    beat_schedule={
        "cleanup-old-scans": {
            "task": "backend.tasks.scan_tasks.cleanup_old_scans",
            "schedule": crontab(hour=2, minute=0),  # Daily at 2 AM UTC
        },
        "threat-feed-refresh": {
            "task": "backend.tasks.scan_tasks.refresh_threat_feeds",
            "schedule": crontab(minute=0),  # Every hour
        },
    },
)
