"""
PhishShield AI – Notification Log ORM Model
"""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from backend.database.connection import Base


class NotificationLog(Base):
    """Log of all outbound notifications sent by the platform."""
    __tablename__ = "notification_logs"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    channel: Mapped[str] = mapped_column(
        Enum("email", "slack", "discord", "telegram", "teams", "webhook", name="notif_channel"),
        nullable=False,
    )
    recipient: Mapped[Optional[str]] = mapped_column(String(255))
    subject: Mapped[Optional[str]] = mapped_column(String(512))
    body: Mapped[Optional[str]] = mapped_column(Text)
    success: Mapped[bool] = mapped_column(Boolean, default=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text)
    related_type: Mapped[Optional[str]] = mapped_column(String(100))
    related_id: Mapped[Optional[str]] = mapped_column(String(100))
    sent_by: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("users.id"))
    sent_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )

    def __repr__(self) -> str:
        return f"<NotificationLog {self.channel} success={self.success}>"
