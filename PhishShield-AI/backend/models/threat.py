"""
PhishShield AI – Threat Report ORM Models
Stores URL scan, email scan, and general threat intelligence results.
"""
import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import DateTime, Enum, Float, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database.connection import Base


class ThreatReport(Base):
    """Aggregated threat intelligence report."""
    __tablename__ = "threat_reports"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    submitted_by: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("users.id"), index=True)
    report_type: Mapped[str] = mapped_column(
        Enum("url", "email", "attachment", "domain", "ip", name="report_type"),
        nullable=False,
    )
    indicator: Mapped[str] = mapped_column(Text, nullable=False)
    risk_score: Mapped[Optional[float]] = mapped_column(Float)
    verdict: Mapped[Optional[str]] = mapped_column(
        Enum("benign", "suspicious", "malicious", "unknown", name="verdict"),
        default="unknown",
    )
    sources: Mapped[Optional[str]] = mapped_column(Text)  # JSON list of source names
    raw_results: Mapped[Optional[str]] = mapped_column(Text)  # Full JSON payload
    notes: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )

    def __repr__(self) -> str:
        return f"<ThreatReport {self.report_type} score={self.risk_score}>"


class URLScanResult(Base):
    """Detailed URL risk analysis result."""
    __tablename__ = "url_scan_results"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    url: Mapped[str] = mapped_column(Text, nullable=False)
    domain: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45))
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    is_phishing: Mapped[bool] = mapped_column(default=False)
    is_malware: Mapped[bool] = mapped_column(default=False)
    is_typosquat: Mapped[bool] = mapped_column(default=False)
    is_homograph: Mapped[bool] = mapped_column(default=False)
    has_redirect: Mapped[bool] = mapped_column(default=False)
    redirect_chain: Mapped[Optional[str]] = mapped_column(Text)  # JSON
    ssl_valid: Mapped[Optional[bool]] = mapped_column()
    ssl_issuer: Mapped[Optional[str]] = mapped_column(String(255))
    domain_age_days: Mapped[Optional[int]] = mapped_column(Integer)
    virustotal_positives: Mapped[Optional[int]] = mapped_column(Integer)
    google_safe_browsing: Mapped[Optional[bool]] = mapped_column()
    phishtank_match: Mapped[Optional[bool]] = mapped_column()
    abuseipdb_score: Mapped[Optional[int]] = mapped_column(Integer)
    features_json: Mapped[Optional[str]] = mapped_column(Text)  # ML features
    scanned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )
    submitted_by: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("users.id"))

    def __repr__(self) -> str:
        return f"<URLScan {self.domain} risk={self.risk_score:.2f}>"


class EmailScanResult(Base):
    """Email phishing analysis result."""
    __tablename__ = "email_scan_results"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    subject: Mapped[Optional[str]] = mapped_column(Text)
    sender: Mapped[Optional[str]] = mapped_column(String(255))
    sender_domain: Mapped[Optional[str]] = mapped_column(String(255))
    recipient: Mapped[Optional[str]] = mapped_column(String(255))
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    is_phishing: Mapped[bool] = mapped_column(default=False)
    is_bec: Mapped[bool] = mapped_column(default=False)  # Business Email Compromise
    spf_pass: Mapped[Optional[bool]] = mapped_column()
    dkim_pass: Mapped[Optional[bool]] = mapped_column()
    dmarc_pass: Mapped[Optional[bool]] = mapped_column()
    has_suspicious_links: Mapped[bool] = mapped_column(default=False)
    has_suspicious_attachment: Mapped[bool] = mapped_column(default=False)
    urgency_score: Mapped[Optional[float]] = mapped_column(Float)
    impersonation_target: Mapped[Optional[str]] = mapped_column(String(255))
    entities_json: Mapped[Optional[str]] = mapped_column(Text)  # Extracted entities
    ml_features_json: Mapped[Optional[str]] = mapped_column(Text)
    raw_headers: Mapped[Optional[str]] = mapped_column(Text)
    submitted_by: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("users.id"))
    scanned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )

    def __repr__(self) -> str:
        return f"<EmailScan from={self.sender} risk={self.risk_score:.2f}>"
