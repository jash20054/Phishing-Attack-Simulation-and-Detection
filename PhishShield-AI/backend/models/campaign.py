"""
PhishShield AI – Campaign ORM Models
Phishing awareness simulation campaigns.
"""
import uuid
from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    Boolean, DateTime, Enum, ForeignKey,
    Integer, String, Text, func,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database.connection import Base


class Campaign(Base):
    """Phishing awareness simulation campaign."""
    __tablename__ = "campaigns"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    status: Mapped[str] = mapped_column(
        Enum("draft", "scheduled", "active", "completed", "cancelled", name="campaign_status"),
        default="draft",
    )
    campaign_type: Mapped[str] = mapped_column(
        Enum("email", "sms", "voice", "mixed", name="campaign_type"),
        default="email",
    )
    template_id: Mapped[Optional[str]] = mapped_column(String(100))
    landing_page_url: Mapped[Optional[str]] = mapped_column(String(512))
    redirect_url: Mapped[Optional[str]] = mapped_column(String(512))
    scheduled_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    send_interval_seconds: Mapped[int] = mapped_column(Integer, default=0)
    track_opens: Mapped[bool] = mapped_column(Boolean, default=True)
    track_clicks: Mapped[bool] = mapped_column(Boolean, default=True)
    track_credentials: Mapped[bool] = mapped_column(Boolean, default=True)
    metadata_json: Mapped[Optional[str]] = mapped_column(Text)  # extra JSON config
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    targets: Mapped[List["CampaignTarget"]] = relationship("CampaignTarget", back_populates="campaign")
    events: Mapped[List["CampaignEvent"]] = relationship("CampaignEvent", back_populates="campaign")

    def __repr__(self) -> str:
        return f"<Campaign {self.name} [{self.status}]>"


class CampaignTarget(Base):
    """Individual target within a campaign."""
    __tablename__ = "campaign_targets"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    campaign_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("campaigns.id"), index=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    first_name: Mapped[Optional[str]] = mapped_column(String(100))
    last_name: Mapped[Optional[str]] = mapped_column(String(100))
    department: Mapped[Optional[str]] = mapped_column(String(100))
    tracking_token: Mapped[str] = mapped_column(String(128), unique=True, default=lambda: uuid.uuid4().hex)
    email_sent: Mapped[bool] = mapped_column(Boolean, default=False)
    email_opened: Mapped[bool] = mapped_column(Boolean, default=False)
    link_clicked: Mapped[bool] = mapped_column(Boolean, default=False)
    credentials_submitted: Mapped[bool] = mapped_column(Boolean, default=False)
    reported_phishing: Mapped[bool] = mapped_column(Boolean, default=False)
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    opened_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    clicked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    campaign: Mapped[Campaign] = relationship("Campaign", back_populates="targets")
    events: Mapped[List["CampaignEvent"]] = relationship("CampaignEvent", back_populates="target")

    def __repr__(self) -> str:
        return f"<CampaignTarget {self.email}>"


class CampaignEvent(Base):
    """Timestamped event log for campaign interactions."""
    __tablename__ = "campaign_events"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    campaign_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("campaigns.id"), index=True)
    target_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("campaign_targets.id"), index=True)
    event_type: Mapped[str] = mapped_column(
        Enum("sent", "opened", "clicked", "submitted", "reported", name="event_type"),
        nullable=False,
    )
    ip_address: Mapped[Optional[str]] = mapped_column(String(45))
    user_agent: Mapped[Optional[str]] = mapped_column(Text)
    details: Mapped[Optional[str]] = mapped_column(Text)  # JSON
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )

    campaign: Mapped[Campaign] = relationship("Campaign", back_populates="events")
    target: Mapped[Optional[CampaignTarget]] = relationship("CampaignTarget", back_populates="events")

    def __repr__(self) -> str:
        return f"<CampaignEvent {self.event_type} @ {self.occurred_at}>"
