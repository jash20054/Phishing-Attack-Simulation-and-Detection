"""
PhishShield AI – ORM Models Package
Import all models here so SQLAlchemy metadata is populated on startup.
"""
from backend.models.user import User, Role, AuditLog
from backend.models.campaign import Campaign, CampaignTarget, CampaignEvent
from backend.models.threat import ThreatReport, URLScanResult, EmailScanResult
from backend.models.attachment import AttachmentScan
from backend.models.notification import NotificationLog

__all__ = [
    "User", "Role", "AuditLog",
    "Campaign", "CampaignTarget", "CampaignEvent",
    "ThreatReport", "URLScanResult", "EmailScanResult",
    "AttachmentScan",
    "NotificationLog",
]
