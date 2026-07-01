"""
PhishShield AI – Report Generator Service
Generates PDF, Excel, and CSV reports for campaigns and threat analysis.
"""
import csv
import io
import logging
from datetime import datetime
from typing import Any, Dict, List

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)


class ReportGeneratorService:
    """Generates exportable reports in multiple formats."""

    async def campaign_pdf(self, campaign, db: AsyncSession) -> bytes:
        """Generate a PDF campaign report."""
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib import colors
        except ImportError:
            return self._pdf_fallback(f"Campaign Report: {campaign.name}")

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        styles = getSampleStyleSheet()
        story = []

        story.append(Paragraph("PhishShield AI – Campaign Report", styles["Title"]))
        story.append(Spacer(1, 12))
        story.append(Paragraph(f"Campaign: {campaign.name}", styles["Heading2"]))
        story.append(Paragraph(f"Status: {campaign.status}", styles["Normal"]))
        story.append(Paragraph(f"Type: {campaign.campaign_type}", styles["Normal"]))
        story.append(Paragraph(f"Created: {campaign.created_at.strftime('%Y-%m-%d %H:%M UTC')}", styles["Normal"]))
        story.append(Spacer(1, 12))

        # Stats table
        from backend.models.campaign import CampaignTarget
        result = await db.execute(
            select(CampaignTarget).where(CampaignTarget.campaign_id == campaign.id)
        )
        targets = result.scalars().all()
        total = len(targets)
        sent = sum(1 for t in targets if t.email_sent)
        opened = sum(1 for t in targets if t.email_opened)
        clicked = sum(1 for t in targets if t.link_clicked)

        data = [
            ["Metric", "Count", "Rate"],
            ["Total Targets", str(total), "100%"],
            ["Emails Sent", str(sent), f"{sent/total*100:.1f}%" if total else "0%"],
            ["Emails Opened", str(opened), f"{opened/sent*100:.1f}%" if sent else "0%"],
            ["Links Clicked", str(clicked), f"{clicked/sent*100:.1f}%" if sent else "0%"],
        ]
        table = Table(data, colWidths=[200, 100, 100])
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ]))
        story.append(table)

        doc.build(story)
        return buffer.getvalue()

    async def campaign_excel(self, campaign, db: AsyncSession) -> bytes:
        """Generate an Excel campaign report."""
        try:
            import openpyxl
            from openpyxl.styles import Font, PatternFill, Alignment
        except ImportError:
            return b""

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Campaign Results"

        # Header
        headers = ["Email", "First Name", "Last Name", "Department",
                   "Email Sent", "Email Opened", "Link Clicked", "Credentials Submitted", "Reported"]
        for col, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col, value=header)
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="003366")
            cell.alignment = Alignment(horizontal="center")

        from backend.models.campaign import CampaignTarget
        result = await db.execute(
            select(CampaignTarget).where(CampaignTarget.campaign_id == campaign.id)
        )
        for row_idx, target in enumerate(result.scalars().all(), 2):
            ws.append([
                target.email, target.first_name, target.last_name, target.department,
                target.email_sent, target.email_opened, target.link_clicked,
                target.credentials_submitted, target.reported_phishing,
            ])

        buffer = io.BytesIO()
        wb.save(buffer)
        return buffer.getvalue()

    async def campaign_csv(self, campaign, db: AsyncSession) -> bytes:
        """Generate a CSV of campaign targets and results."""
        from backend.models.campaign import CampaignTarget
        result = await db.execute(
            select(CampaignTarget).where(CampaignTarget.campaign_id == campaign.id)
        )
        targets = result.scalars().all()

        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=[
            "email", "first_name", "last_name", "department",
            "email_sent", "email_opened", "link_clicked",
            "credentials_submitted", "reported_phishing", "sent_at",
        ])
        writer.writeheader()
        for t in targets:
            writer.writerow({
                "email": t.email,
                "first_name": t.first_name or "",
                "last_name": t.last_name or "",
                "department": t.department or "",
                "email_sent": t.email_sent,
                "email_opened": t.email_opened,
                "link_clicked": t.link_clicked,
                "credentials_submitted": t.credentials_submitted,
                "reported_phishing": t.reported_phishing,
                "sent_at": t.sent_at.isoformat() if t.sent_at else "",
            })
        return buffer.getvalue().encode("utf-8")

    async def threat_summary_pdf(self, since: datetime, db: AsyncSession) -> bytes:
        """Generate a threat analysis summary PDF."""
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
        except ImportError:
            return self._pdf_fallback("Threat Summary Report")

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        styles = getSampleStyleSheet()
        story = [
            Paragraph("PhishShield AI – Threat Intelligence Summary", styles["Title"]),
            Spacer(1, 12),
            Paragraph(f"Period: {since.strftime('%Y-%m-%d')} to {datetime.utcnow().strftime('%Y-%m-%d')}", styles["Normal"]),
        ]
        doc.build(story)
        return buffer.getvalue()

    @staticmethod
    def _pdf_fallback(title: str) -> bytes:
        """Minimal PDF bytes when reportlab is not installed."""
        return (
            f"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            f"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            f"3 0 obj<</Type/Page/MediaBox[0 0 612 792]/Parent 2 0 R/Resources<<>>>>endobj\n"
            f"xref\n0 4\ntrailer<</Size 4/Root 1 0 R>>\nstartxref\n0\n%%EOF"
        ).encode()
