"""
PhishShield AI – API v1 Master Router
All feature routers are registered here.
"""
from fastapi import APIRouter

from backend.api.v1.endpoints import (
    auth,
    users,
    campaigns,
    email_analysis,
    url_analysis,
    attachment_analysis,
    website_analysis,
    threat_intelligence,
    dashboard,
    reports,
    notifications,
    ai_assistant,
    health,
    tracking,
)

api_router = APIRouter()

api_router.include_router(health.router, prefix="/health", tags=["Health"])
api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])
api_router.include_router(users.router, prefix="/users", tags=["Users"])
api_router.include_router(campaigns.router, prefix="/campaigns", tags=["Campaigns"])
api_router.include_router(email_analysis.router, prefix="/analyze/email", tags=["Email Analysis"])
api_router.include_router(url_analysis.router, prefix="/analyze/url", tags=["URL Analysis"])
api_router.include_router(attachment_analysis.router, prefix="/analyze/attachment", tags=["Attachment Analysis"])
api_router.include_router(website_analysis.router, prefix="/analyze/website", tags=["Website Analysis"])
api_router.include_router(threat_intelligence.router, prefix="/threat-intel", tags=["Threat Intelligence"])
api_router.include_router(dashboard.router, prefix="/dashboard", tags=["Dashboard"])
api_router.include_router(reports.router, prefix="/reports", tags=["Reports"])
api_router.include_router(notifications.router, prefix="/notifications", tags=["Notifications"])
api_router.include_router(ai_assistant.router, prefix="/assistant", tags=["AI Assistant"])
api_router.include_router(tracking.router, prefix="/track", tags=["Campaign Tracking"])
