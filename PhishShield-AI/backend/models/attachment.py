"""
PhishShield AI – Attachment Scan ORM Model
"""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from backend.database.connection import Base


class AttachmentScan(Base):
    """Malware / phishing attachment analysis record."""
    __tablename__ = "attachment_scans"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_size: Mapped[Optional[int]] = mapped_column(Integer)
    mime_type: Mapped[Optional[str]] = mapped_column(String(100))
    sha256: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    md5: Mapped[Optional[str]] = mapped_column(String(32))
    is_malicious: Mapped[bool] = mapped_column(Boolean, default=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    has_macros: Mapped[bool] = mapped_column(Boolean, default=False)
    has_obfuscation: Mapped[bool] = mapped_column(Boolean, default=False)
    has_embedded_url: Mapped[bool] = mapped_column(Boolean, default=False)
    yara_matches: Mapped[Optional[str]] = mapped_column(Text)  # JSON list of rule names
    virustotal_positives: Mapped[Optional[int]] = mapped_column(Integer)
    virustotal_total: Mapped[Optional[int]] = mapped_column(Integer)
    extracted_urls: Mapped[Optional[str]] = mapped_column(Text)  # JSON list
    analysis_details: Mapped[Optional[str]] = mapped_column(Text)  # Full JSON report
    submitted_by: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("users.id"))
    scanned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )

    def __repr__(self) -> str:
        return f"<AttachmentScan {self.filename} malicious={self.is_malicious}>"
