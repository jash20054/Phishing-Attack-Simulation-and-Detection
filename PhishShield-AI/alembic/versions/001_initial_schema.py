"""Initial database schema

Revision ID: 001_initial
Revises:
Create Date: 2025-01-01 00:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "001_initial"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Create enums
    op.execute("CREATE TYPE audit_status AS ENUM ('success', 'failure', 'warning')")
    op.execute("CREATE TYPE campaign_status AS ENUM ('draft', 'scheduled', 'active', 'completed', 'cancelled')")
    op.execute("CREATE TYPE campaign_type AS ENUM ('email', 'sms', 'voice', 'mixed')")
    op.execute("CREATE TYPE event_type AS ENUM ('sent', 'opened', 'clicked', 'submitted', 'reported')")
    op.execute("CREATE TYPE report_type AS ENUM ('url', 'email', 'attachment', 'domain', 'ip')")
    op.execute("CREATE TYPE verdict AS ENUM ('benign', 'suspicious', 'malicious', 'unknown')")
    op.execute("CREATE TYPE notif_channel AS ENUM ('email', 'slack', 'discord', 'telegram', 'teams', 'webhook')")

    # roles
    op.create_table(
        "roles",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(50), nullable=False, unique=True),
        sa.Column("description", sa.Text),
        sa.Column("permissions", sa.Text),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    # users
    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("email", sa.String(255), nullable=False, unique=True, index=True),
        sa.Column("username", sa.String(100), nullable=False, unique=True),
        sa.Column("hashed_password", sa.String(255), nullable=False),
        sa.Column("full_name", sa.String(255)),
        sa.Column("is_active", sa.Boolean, default=True),
        sa.Column("is_verified", sa.Boolean, default=False),
        sa.Column("mfa_enabled", sa.Boolean, default=False),
        sa.Column("mfa_secret", sa.String(64)),
        sa.Column("role_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("roles.id")),
        sa.Column("department", sa.String(100)),
        sa.Column("last_login", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    # audit_logs
    op.create_table(
        "audit_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), index=True),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("resource_type", sa.String(100)),
        sa.Column("resource_id", sa.String(255)),
        sa.Column("ip_address", sa.String(45)),
        sa.Column("user_agent", sa.Text),
        sa.Column("details", sa.Text),
        sa.Column("status", sa.Enum("success", "failure", "warning", name="audit_status")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), index=True),
    )

    # campaigns
    op.create_table(
        "campaigns",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id")),
        sa.Column("status", sa.Enum("draft", "scheduled", "active", "completed", "cancelled", name="campaign_status")),
        sa.Column("campaign_type", sa.Enum("email", "sms", "voice", "mixed", name="campaign_type")),
        sa.Column("template_id", sa.String(100)),
        sa.Column("landing_page_url", sa.String(512)),
        sa.Column("redirect_url", sa.String(512)),
        sa.Column("scheduled_at", sa.DateTime(timezone=True)),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("send_interval_seconds", sa.Integer, default=0),
        sa.Column("track_opens", sa.Boolean, default=True),
        sa.Column("track_clicks", sa.Boolean, default=True),
        sa.Column("track_credentials", sa.Boolean, default=True),
        sa.Column("metadata_json", sa.Text),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    # campaign_targets
    op.create_table(
        "campaign_targets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("campaign_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("campaigns.id"), index=True),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("first_name", sa.String(100)),
        sa.Column("last_name", sa.String(100)),
        sa.Column("department", sa.String(100)),
        sa.Column("tracking_token", sa.String(128), unique=True),
        sa.Column("email_sent", sa.Boolean, default=False),
        sa.Column("email_opened", sa.Boolean, default=False),
        sa.Column("link_clicked", sa.Boolean, default=False),
        sa.Column("credentials_submitted", sa.Boolean, default=False),
        sa.Column("reported_phishing", sa.Boolean, default=False),
        sa.Column("sent_at", sa.DateTime(timezone=True)),
        sa.Column("opened_at", sa.DateTime(timezone=True)),
        sa.Column("clicked_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    # campaign_events
    op.create_table(
        "campaign_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("campaign_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("campaigns.id"), index=True),
        sa.Column("target_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("campaign_targets.id"), index=True),
        sa.Column("event_type", sa.Enum("sent", "opened", "clicked", "submitted", "reported", name="event_type")),
        sa.Column("ip_address", sa.String(45)),
        sa.Column("user_agent", sa.Text),
        sa.Column("details", sa.Text),
        sa.Column("occurred_at", sa.DateTime(timezone=True), server_default=sa.func.now(), index=True),
    )

    # threat_reports, url_scan_results, email_scan_results, attachment_scans, notification_logs
    op.create_table(
        "threat_reports",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("submitted_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), index=True),
        sa.Column("report_type", sa.Enum("url", "email", "attachment", "domain", "ip", name="report_type")),
        sa.Column("indicator", sa.Text, nullable=False),
        sa.Column("risk_score", sa.Float),
        sa.Column("verdict", sa.Enum("benign", "suspicious", "malicious", "unknown", name="verdict")),
        sa.Column("sources", sa.Text),
        sa.Column("raw_results", sa.Text),
        sa.Column("notes", sa.Text),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), index=True),
    )

    op.create_table(
        "url_scan_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("url", sa.Text, nullable=False),
        sa.Column("domain", sa.String(255), index=True),
        sa.Column("ip_address", sa.String(45)),
        sa.Column("risk_score", sa.Float, default=0.0),
        sa.Column("is_phishing", sa.Boolean, default=False),
        sa.Column("is_malware", sa.Boolean, default=False),
        sa.Column("is_typosquat", sa.Boolean, default=False),
        sa.Column("is_homograph", sa.Boolean, default=False),
        sa.Column("has_redirect", sa.Boolean, default=False),
        sa.Column("redirect_chain", sa.Text),
        sa.Column("ssl_valid", sa.Boolean),
        sa.Column("ssl_issuer", sa.String(255)),
        sa.Column("domain_age_days", sa.Integer),
        sa.Column("virustotal_positives", sa.Integer),
        sa.Column("google_safe_browsing", sa.Boolean),
        sa.Column("phishtank_match", sa.Boolean),
        sa.Column("abuseipdb_score", sa.Integer),
        sa.Column("features_json", sa.Text),
        sa.Column("scanned_at", sa.DateTime(timezone=True), server_default=sa.func.now(), index=True),
        sa.Column("submitted_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id")),
    )

    op.create_table(
        "email_scan_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("subject", sa.Text),
        sa.Column("sender", sa.String(255)),
        sa.Column("sender_domain", sa.String(255)),
        sa.Column("recipient", sa.String(255)),
        sa.Column("risk_score", sa.Float, default=0.0),
        sa.Column("is_phishing", sa.Boolean, default=False),
        sa.Column("is_bec", sa.Boolean, default=False),
        sa.Column("spf_pass", sa.Boolean),
        sa.Column("dkim_pass", sa.Boolean),
        sa.Column("dmarc_pass", sa.Boolean),
        sa.Column("has_suspicious_links", sa.Boolean, default=False),
        sa.Column("has_suspicious_attachment", sa.Boolean, default=False),
        sa.Column("urgency_score", sa.Float),
        sa.Column("impersonation_target", sa.String(255)),
        sa.Column("entities_json", sa.Text),
        sa.Column("ml_features_json", sa.Text),
        sa.Column("raw_headers", sa.Text),
        sa.Column("submitted_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id")),
        sa.Column("scanned_at", sa.DateTime(timezone=True), server_default=sa.func.now(), index=True),
    )

    op.create_table(
        "attachment_scans",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("file_size", sa.Integer),
        sa.Column("mime_type", sa.String(100)),
        sa.Column("sha256", sa.String(64), index=True),
        sa.Column("md5", sa.String(32)),
        sa.Column("is_malicious", sa.Boolean, default=False),
        sa.Column("risk_score", sa.Float, default=0.0),
        sa.Column("has_macros", sa.Boolean, default=False),
        sa.Column("has_obfuscation", sa.Boolean, default=False),
        sa.Column("has_embedded_url", sa.Boolean, default=False),
        sa.Column("yara_matches", sa.Text),
        sa.Column("virustotal_positives", sa.Integer),
        sa.Column("virustotal_total", sa.Integer),
        sa.Column("extracted_urls", sa.Text),
        sa.Column("analysis_details", sa.Text),
        sa.Column("submitted_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id")),
        sa.Column("scanned_at", sa.DateTime(timezone=True), server_default=sa.func.now(), index=True),
    )

    op.create_table(
        "notification_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("channel", sa.Enum("email", "slack", "discord", "telegram", "teams", "webhook", name="notif_channel")),
        sa.Column("recipient", sa.String(255)),
        sa.Column("subject", sa.String(512)),
        sa.Column("body", sa.Text),
        sa.Column("success", sa.Boolean, default=False),
        sa.Column("error_message", sa.Text),
        sa.Column("related_type", sa.String(100)),
        sa.Column("related_id", sa.String(100)),
        sa.Column("sent_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id")),
        sa.Column("sent_at", sa.DateTime(timezone=True), server_default=sa.func.now(), index=True),
    )


def downgrade() -> None:
    op.drop_table("notification_logs")
    op.drop_table("attachment_scans")
    op.drop_table("email_scan_results")
    op.drop_table("url_scan_results")
    op.drop_table("threat_reports")
    op.drop_table("campaign_events")
    op.drop_table("campaign_targets")
    op.drop_table("campaigns")
    op.drop_table("audit_logs")
    op.drop_table("users")
    op.drop_table("roles")
    op.execute("DROP TYPE IF EXISTS notif_channel")
    op.execute("DROP TYPE IF EXISTS verdict")
    op.execute("DROP TYPE IF EXISTS report_type")
    op.execute("DROP TYPE IF EXISTS event_type")
    op.execute("DROP TYPE IF EXISTS campaign_type")
    op.execute("DROP TYPE IF EXISTS campaign_status")
    op.execute("DROP TYPE IF EXISTS audit_status")
