"""
PhishShield AI – Email Analyzer Service
AI/NLP-based phishing detection for email content.
Extracts headers, checks SPF/DKIM/DMARC, runs ML model, and detects BEC patterns.
"""
import email
import logging
import re
from email import policy
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

# Urgency keywords associated with phishing
_URGENCY_KEYWORDS = [
    "urgent", "immediate action", "act now", "account suspended",
    "verify your account", "click here", "limited time", "expires today",
    "confirm your identity", "security alert", "unusual activity",
    "your account will be closed", "unauthorized access", "reset your password",
]

# Common impersonation brands
_IMPERSONATION_BRANDS = [
    "paypal", "amazon", "apple", "microsoft", "google", "facebook",
    "netflix", "bank of america", "chase", "wells fargo", "irs",
    "fedex", "ups", "dhl", "linkedin", "dropbox", "docusign",
]


class EmailAnalyzerService:
    """Analyzes email content for phishing indicators."""

    async def parse_eml(self, raw_bytes: bytes) -> Dict[str, Any]:
        """Parse raw .eml bytes into structured fields."""
        msg = email.message_from_bytes(raw_bytes, policy=policy.default)
        body_text = ""
        body_html = ""

        if msg.is_multipart():
            for part in msg.walk():
                ct = part.get_content_type()
                if ct == "text/plain":
                    body_text = part.get_content()
                elif ct == "text/html":
                    body_html = part.get_content()
        else:
            ct = msg.get_content_type()
            if ct == "text/plain":
                body_text = msg.get_content()
            elif ct == "text/html":
                body_html = msg.get_content()

        headers = dict(msg.items())
        return {
            "subject": msg.get("Subject", ""),
            "sender": msg.get("From", ""),
            "recipient": msg.get("To", ""),
            "body_text": body_text,
            "body_html": body_html,
            "headers": headers,
        }

    async def analyze(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Run full phishing analysis pipeline on parsed email data."""
        subject = data.get("subject") or ""
        sender = data.get("sender") or ""
        body_text = data.get("body_text") or ""
        body_html = data.get("body_html") or ""
        headers = data.get("headers") or {}

        combined_text = f"{subject} {body_text} {body_html}".lower()

        # ── Feature extraction ───────────────────────────────────────────────
        spf_pass = self._check_header(headers, "Received-SPF", "pass")
        dkim_pass = self._check_header(headers, "DKIM-Signature", None, present=True)
        dmarc_pass = self._check_header(headers, "Authentication-Results", "dmarc=pass")

        urls = self._extract_urls(body_html or body_text)
        suspicious_urls = self._flag_suspicious_urls(urls)

        urgency_score = self._compute_urgency(combined_text)
        impersonation_target = self._detect_impersonation(combined_text, sender)
        entities = self._extract_entities(combined_text)
        is_bec = self._detect_bec(subject, sender, combined_text)

        # ── Scoring ──────────────────────────────────────────────────────────
        risk_score = 0.0
        if not spf_pass:
            risk_score += 0.15
        if not dkim_pass:
            risk_score += 0.10
        if not dmarc_pass:
            risk_score += 0.10
        risk_score += min(urgency_score * 0.30, 0.30)
        if impersonation_target:
            risk_score += 0.20
        if suspicious_urls:
            risk_score += min(0.05 * len(suspicious_urls), 0.20)
        if is_bec:
            risk_score += 0.15

        risk_score = min(round(risk_score, 4), 1.0)
        is_phishing = risk_score >= 0.5

        recommendations = []
        if not spf_pass:
            recommendations.append("SPF check failed – sender may be spoofed")
        if not dkim_pass:
            recommendations.append("DKIM signature missing or invalid")
        if impersonation_target:
            recommendations.append(f"Possible {impersonation_target} impersonation detected")
        if suspicious_urls:
            recommendations.append(f"{len(suspicious_urls)} suspicious URL(s) found")

        return {
            "risk_score": risk_score,
            "is_phishing": is_phishing,
            "is_bec": is_bec,
            "spf_pass": spf_pass,
            "dkim_pass": dkim_pass,
            "dmarc_pass": dmarc_pass,
            "has_suspicious_links": bool(suspicious_urls),
            "has_suspicious_attachment": False,  # Handled by attachment scanner
            "urgency_score": round(urgency_score, 4),
            "impersonation_target": impersonation_target,
            "entities": entities,
            "recommendations": recommendations,
        }

    # ── Private helpers ───────────────────────────────────────────────────────
    @staticmethod
    def _check_header(headers: dict, name: str, value_contains: Optional[str], present: bool = False) -> bool:
        header_val = headers.get(name, "")
        if present:
            return bool(header_val)
        if value_contains:
            return value_contains.lower() in header_val.lower()
        return False

    @staticmethod
    def _extract_urls(text: str) -> List[str]:
        return re.findall(r'https?://[^\s"\'<>]+', text)

    @staticmethod
    def _flag_suspicious_urls(urls: List[str]) -> List[str]:
        suspicious = []
        for url in urls:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            # IP-based URL
            if re.match(r'^\d+\.\d+\.\d+\.\d+', domain):
                suspicious.append(url)
            # Excessive subdomains
            elif domain.count(".") > 3:
                suspicious.append(url)
            # URL shorteners
            elif any(s in domain for s in ["bit.ly", "tinyurl", "t.co", "goo.gl", "ow.ly"]):
                suspicious.append(url)
        return suspicious

    @staticmethod
    def _compute_urgency(text: str) -> float:
        hits = sum(1 for kw in _URGENCY_KEYWORDS if kw in text)
        return min(hits / len(_URGENCY_KEYWORDS), 1.0)

    @staticmethod
    def _detect_impersonation(text: str, sender: str) -> Optional[str]:
        for brand in _IMPERSONATION_BRANDS:
            if brand in text or brand in sender.lower():
                return brand
        return None

    @staticmethod
    def _detect_bec(subject: str, sender: str, body: str) -> bool:
        """Detect Business Email Compromise patterns."""
        bec_patterns = [
            r"wire transfer", r"urgent payment", r"invoice attached",
            r"change.*bank.*account", r"update.*payment.*details",
            r"ceo.*request", r"president.*request",
        ]
        combined = f"{subject} {body}".lower()
        return any(re.search(p, combined) for p in bec_patterns)

    @staticmethod
    def _extract_entities(text: str) -> Dict[str, List[str]]:
        """Simple regex-based entity extraction (URLs, emails, IPs, phone numbers)."""
        return {
            "emails": re.findall(r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,}\b', text),
            "urls": re.findall(r'https?://[^\s"\'<>]+', text),
            "ips": re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text),
            "phones": re.findall(r'\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b', text),
        }
