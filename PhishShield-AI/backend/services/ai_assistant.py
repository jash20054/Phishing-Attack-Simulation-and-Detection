"""
PhishShield AI – AI Security Assistant Service
RAG-powered chatbot for phishing intelligence Q&A using OpenAI or a local fallback.
"""
import logging
import re
from typing import Any, Dict, List, Optional

from config.settings import settings

logger = logging.getLogger(__name__)

# Static knowledge base for RAG fallback (no external LLM)
_KNOWLEDGE_BASE = {
    "phishing": "Phishing is a social engineering attack where attackers impersonate trusted entities to steal credentials or install malware.",
    "spear phishing": "Spear phishing is a targeted phishing attack directed at a specific individual or organization, often using personalized information.",
    "bec": "Business Email Compromise (BEC) involves fraudulent emails impersonating executives or vendors to trick employees into transferring funds or revealing data.",
    "smishing": "Smishing is phishing via SMS text messages, often containing malicious links or fake alerts.",
    "vishing": "Vishing is voice phishing – fraudulent phone calls from attackers posing as trusted organizations.",
    "typosquatting": "Typosquatting registers misspelled domain names (e.g., paypa1.com) to trick users visiting mistyped URLs.",
    "homograph attack": "A homograph attack uses visually similar Unicode characters to spoof domain names (e.g., аpple.com using a Cyrillic 'а').",
    "dmarc": "DMARC (Domain-based Message Authentication) prevents email spoofing by letting domain owners publish policies on email handling.",
    "spf": "SPF (Sender Policy Framework) specifies which mail servers are allowed to send email on behalf of a domain.",
    "dkim": "DKIM (DomainKeys Identified Mail) adds a digital signature to emails to verify the sender's domain.",
}

_SECURITY_TIPS = {
    "general": [
        "Always verify sender email addresses, especially for financial requests.",
        "Hover over links before clicking to inspect the actual destination URL.",
        "Enable Multi-Factor Authentication (MFA) on all important accounts.",
        "Report suspicious emails to your security team immediately.",
        "Never enter credentials on sites you reached via an email link.",
    ],
    "email": [
        "Check if the sender's display name matches their actual email address.",
        "Be cautious of emails creating urgency or fear.",
        "Look for SPF/DKIM/DMARC failures in email headers.",
        "Treat unexpected attachments as suspicious, even from known contacts.",
    ],
    "url": [
        "Verify HTTPS before entering any sensitive data on a website.",
        "Use URL scanning tools to check unfamiliar links before visiting.",
        "Check for subtle misspellings in domain names.",
        "Avoid clicking shortened URLs from unknown sources.",
    ],
    "attachment": [
        "Disable macros in Office documents from unknown sources.",
        "Scan attachments with antivirus before opening.",
        "Be suspicious of password-protected archives that bypass email filters.",
    ],
}


class AIAssistantService:
    """Provides AI-powered security Q&A and text analysis."""

    def __init__(self):
        self._openai_client = None
        if settings.openai_api_key:
            try:
                from openai import AsyncOpenAI
                self._openai_client = AsyncOpenAI(api_key=settings.openai_api_key)
                logger.info("OpenAI client initialized")
            except ImportError:
                logger.warning("openai package not installed, using knowledge base fallback")

    async def chat(
        self,
        message: str,
        history: List[Any],
        context_type: Optional[str] = None,
        context_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Process a chat message and return a response."""

        # Retrieve relevant context from knowledge base (RAG step)
        rag_context = self._retrieve_context(message)

        if self._openai_client:
            return await self._openai_chat(message, history, rag_context)
        else:
            return self._fallback_chat(message, rag_context)

    async def get_security_tips(self, topic: Optional[str] = None) -> List[str]:
        if topic and topic in _SECURITY_TIPS:
            return _SECURITY_TIPS[topic]
        # Return all tips
        all_tips = []
        for tips in _SECURITY_TIPS.values():
            all_tips.extend(tips)
        return all_tips

    async def analyze_text(self, text: str) -> Dict[str, Any]:
        """Analyze text for social engineering and phishing indicators."""
        text_lower = text.lower()
        indicators = []
        urgency_hits = []
        threat_hits = []

        urgency_words = ["urgent", "immediately", "right now", "act now", "expires", "limited time"]
        threat_words = ["account suspended", "verify your account", "unauthorized access",
                       "security alert", "your password", "click here", "confirm now"]

        for word in urgency_words:
            if word in text_lower:
                urgency_hits.append(word)

        for word in threat_words:
            if word in text_lower:
                threat_hits.append(word)

        if urgency_hits:
            indicators.append(f"Urgency language detected: {', '.join(urgency_hits)}")
        if threat_hits:
            indicators.append(f"Threat/action cues: {', '.join(threat_hits)}")

        urls = re.findall(r'https?://[^\s]+', text)
        if urls:
            indicators.append(f"{len(urls)} URL(s) detected")

        score = min((len(urgency_hits) * 0.1 + len(threat_hits) * 0.15), 1.0)

        return {
            "risk_score": round(score, 4),
            "indicators": indicators,
            "urgency_phrases": urgency_hits,
            "threat_phrases": threat_hits,
            "urls_found": urls,
            "verdict": "suspicious" if score >= 0.3 else "likely_benign",
        }

    # ── Private helpers ───────────────────────────────────────────────────────
    @staticmethod
    def _retrieve_context(message: str) -> str:
        msg_lower = message.lower()
        relevant = []
        for key, info in _KNOWLEDGE_BASE.items():
            if key in msg_lower:
                relevant.append(info)
        return " ".join(relevant[:3]) if relevant else ""

    async def _openai_chat(self, message: str, history: List[Any], context: str) -> Dict:
        system_prompt = (
            "You are PhishShield AI, an expert cybersecurity assistant specializing in phishing detection, "
            "email security, and threat intelligence. Provide accurate, actionable security advice. "
            "Always recommend safe practices and caution against clicking unknown links. "
        )
        if context:
            system_prompt += f"\nRelevant context: {context}"

        messages = [{"role": "system", "content": system_prompt}]
        for h in history[-10:]:
            messages.append({"role": h.role, "content": h.content})
        messages.append({"role": "user", "content": message})

        response = await self._openai_client.chat.completions.create(
            model="gpt-4o-mini",
            messages=messages,
            max_tokens=500,
            temperature=0.3,
        )
        reply = response.choices[0].message.content
        return {
            "reply": reply,
            "sources": ["OpenAI GPT-4o-mini", "PhishShield Knowledge Base"],
            "confidence": 0.85,
            "follow_up_questions": [
                "What are common signs of a phishing email?",
                "How can I check if a URL is safe?",
                "What should I do if I clicked a suspicious link?",
            ],
        }

    @staticmethod
    def _fallback_chat(message: str, context: str) -> Dict:
        """Simple keyword-based fallback when no LLM is available."""
        msg_lower = message.lower()
        reply = "I can help you understand phishing threats and detection methods. "

        for key, info in _KNOWLEDGE_BASE.items():
            if key in msg_lower:
                reply = info
                break
        else:
            reply += (
                "Please describe the specific threat or indicator you'd like to understand, "
                "or ask about phishing, BEC, typosquatting, DMARC, SPF, or DKIM."
            )

        if context:
            reply = f"{reply}\n\nAdditional context: {context}"

        return {
            "reply": reply,
            "sources": ["PhishShield Knowledge Base"],
            "confidence": 0.60,
            "follow_up_questions": [
                "What is a BEC attack?",
                "How does DMARC protect against spoofing?",
                "What is typosquatting?",
            ],
        }
