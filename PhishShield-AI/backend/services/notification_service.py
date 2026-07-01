"""
PhishShield AI – Notification Service
Sends alerts via Slack, Microsoft Teams, Telegram, Discord, and SMTP email.
"""
import logging
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional

import aiohttp

from config.settings import settings

logger = logging.getLogger(__name__)

_SEVERITY_COLORS = {
    "low": "#36a64f",
    "medium": "#ff9900",
    "high": "#e01e5a",
    "critical": "#7b0000",
}

_SEVERITY_EMOJI = {
    "low": "🟢",
    "medium": "🟡",
    "high": "🔴",
    "critical": "🚨",
}


class NotificationService:
    """Multi-channel notification dispatcher."""

    async def send_alert(self, title: str, message: str, severity: str = "high") -> None:
        """Broadcast alert to all configured channels."""
        import asyncio
        tasks = []
        if settings.slack_webhook_url:
            tasks.append(self._send_slack(title, message, severity))
        if settings.teams_webhook_url:
            tasks.append(self._send_teams(title, message, severity))
        if settings.telegram_bot_token and settings.telegram_chat_id:
            tasks.append(self._send_telegram(title, message, severity))
        if settings.discord_webhook_url:
            tasks.append(self._send_discord(title, message, severity))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def send_test(self, channel: str, recipient: Optional[str], message: str) -> bool:
        try:
            if channel == "slack":
                return await self._send_slack("PhishShield Test", message, "low")
            elif channel == "teams":
                return await self._send_teams("PhishShield Test", message, "low")
            elif channel == "telegram":
                return await self._send_telegram("PhishShield Test", message, "low")
            elif channel == "discord":
                return await self._send_discord("PhishShield Test", message, "low")
            elif channel == "email":
                return await self._send_email(
                    to=recipient or settings.smtp_user or "",
                    subject="PhishShield AI – Test Notification",
                    body=message,
                )
        except Exception as exc:
            logger.error("Test notification failed for %s: %s", channel, exc)
        return False

    async def _send_slack(self, title: str, message: str, severity: str) -> bool:
        if not settings.slack_webhook_url:
            return False
        emoji = _SEVERITY_EMOJI.get(severity, "⚠️")
        color = _SEVERITY_COLORS.get(severity, "#aaaaaa")
        payload = {
            "attachments": [{
                "color": color,
                "title": f"{emoji} {title}",
                "text": message,
                "footer": "PhishShield AI",
            }]
        }
        return await self._post_webhook(settings.slack_webhook_url, payload)

    async def _send_teams(self, title: str, message: str, severity: str) -> bool:
        if not settings.teams_webhook_url:
            return False
        color = _SEVERITY_COLORS.get(severity, "#aaaaaa").lstrip("#")
        payload = {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "themeColor": color,
            "summary": title,
            "sections": [{"activityTitle": title, "activityText": message}],
        }
        return await self._post_webhook(settings.teams_webhook_url, payload)

    async def _send_telegram(self, title: str, message: str, severity: str) -> bool:
        if not settings.telegram_bot_token or not settings.telegram_chat_id:
            return False
        emoji = _SEVERITY_EMOJI.get(severity, "⚠️")
        text = f"{emoji} *{title}*\n\n{message}"
        url = f"https://api.telegram.org/bot{settings.telegram_bot_token}/sendMessage"
        payload = {
            "chat_id": settings.telegram_chat_id,
            "text": text,
            "parse_mode": "Markdown",
        }
        return await self._post_webhook(url, payload)

    async def _send_discord(self, title: str, message: str, severity: str) -> bool:
        if not settings.discord_webhook_url:
            return False
        color_int = int(_SEVERITY_COLORS.get(severity, "#aaaaaa").lstrip("#"), 16)
        payload = {
            "embeds": [{
                "title": title,
                "description": message,
                "color": color_int,
                "footer": {"text": "PhishShield AI"},
            }]
        }
        return await self._post_webhook(settings.discord_webhook_url, payload)

    @staticmethod
    async def _post_webhook(url: str, payload: dict) -> bool:
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    url,
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    return resp.status in (200, 204)
        except Exception as exc:
            logger.error("Webhook POST failed (%s): %s", url, exc)
            return False

    @staticmethod
    async def _send_email(to: str, subject: str, body: str) -> bool:
        if not settings.smtp_user or not settings.smtp_password:
            logger.warning("SMTP credentials not configured")
            return False
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = settings.email_from
            msg["To"] = to
            msg.attach(MIMEText(body, "plain"))

            with smtplib.SMTP(settings.smtp_host, settings.smtp_port) as smtp:
                smtp.ehlo()
                smtp.starttls()
                smtp.login(settings.smtp_user, settings.smtp_password)
                smtp.sendmail(settings.email_from, [to], msg.as_string())
            return True
        except Exception as exc:
            logger.error("Email send failed: %s", exc)
            return False
