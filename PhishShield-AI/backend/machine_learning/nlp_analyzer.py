"""
PhishShield AI – NLP Analyzer
Named entity recognition, sentiment analysis, urgency detection,
and BEC pattern matching using spaCy and Transformers.
"""
import logging
import re
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# spaCy model name – will be loaded lazily
_SPACY_MODEL = "en_core_web_sm"
_nlp = None

# Transformer model for zero-shot classification (optional)
_classifier = None


def _get_nlp():
    global _nlp
    if _nlp is None:
        try:
            import spacy
            _nlp = spacy.load(_SPACY_MODEL)
            logger.info("spaCy model loaded: %s", _SPACY_MODEL)
        except Exception as exc:
            logger.warning("spaCy not available (%s), using regex fallback", exc)
    return _nlp


def _get_classifier():
    global _classifier
    if _classifier is None:
        try:
            from transformers import pipeline
            _classifier = pipeline(
                "zero-shot-classification",
                model="facebook/bart-large-mnli",
                device=-1,
            )
            logger.info("Zero-shot classifier loaded")
        except Exception as exc:
            logger.debug("Transformers pipeline not available: %s", exc)
    return _classifier


class NLPAnalyzer:
    """
    Analyzes email and URL text using NLP techniques.
    - Named Entity Recognition (NER): people, organizations, emails, phones
    - Intent classification: urgency, threat, financial request
    - BEC detection patterns
    - Social engineering cue detection
    """

    def analyze_email(self, text: str) -> Dict[str, Any]:
        """Run full NLP analysis on email text."""
        result = {
            "entities": self._extract_entities(text),
            "urgency_level": self._detect_urgency(text),
            "social_engineering_cues": self._detect_social_engineering(text),
            "intent": self._classify_intent(text),
            "sentiment": self._analyze_sentiment(text),
            "language": self._detect_language(text),
            "bec_indicators": self._detect_bec_indicators(text),
        }
        return result

    def extract_iocs(self, text: str) -> Dict[str, List[str]]:
        """Extract Indicators of Compromise from text."""
        return {
            "urls": re.findall(r'https?://[^\s"\'<>]+', text),
            "emails": re.findall(r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b', text),
            "ips": re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text),
            "domains": re.findall(r'\b(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}\b', text),
            "hashes_md5": re.findall(r'\b[a-fA-F0-9]{32}\b', text),
            "hashes_sha256": re.findall(r'\b[a-fA-F0-9]{64}\b', text),
            "cve_ids": re.findall(r'CVE-\d{4}-\d{4,7}', text, re.IGNORECASE),
        }

    def _extract_entities(self, text: str) -> Dict[str, List[str]]:
        nlp = _get_nlp()
        if nlp:
            doc = nlp(text[:5000])  # Limit to avoid memory issues
            entities: Dict[str, List[str]] = {}
            for ent in doc.ents:
                entities.setdefault(ent.label_, []).append(ent.text)
            return entities
        # Fallback: regex-based extraction
        return {
            "EMAIL": re.findall(r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b', text),
            "URL": re.findall(r'https?://[^\s]+', text),
        }

    @staticmethod
    def _detect_urgency(text: str) -> str:
        text_lower = text.lower()
        critical = ["immediately", "right now", "urgent action required", "account will be closed"]
        high = ["urgent", "act now", "limited time", "expires today", "within 24 hours"]
        medium = ["as soon as possible", "please verify", "required", "confirm"]

        if any(k in text_lower for k in critical):
            return "critical"
        if any(k in text_lower for k in high):
            return "high"
        if any(k in text_lower for k in medium):
            return "medium"
        return "low"

    @staticmethod
    def _detect_social_engineering(text: str) -> List[str]:
        text_lower = text.lower()
        cues = []
        patterns = {
            "authority": ["ceo", "president", "director", "manager", "it department", "bank", "irs", "fbi"],
            "urgency": ["urgent", "immediately", "right now", "act now"],
            "fear": ["suspended", "closed", "unauthorized", "hacked", "compromised", "fraud"],
            "reward": ["congratulations", "winner", "prize", "free", "gift", "reward"],
            "social_proof": ["all employees", "everyone", "team", "colleagues"],
            "scarcity": ["limited", "only", "last chance", "expiring"],
        }
        for category, keywords in patterns.items():
            if any(k in text_lower for k in keywords):
                cues.append(category)
        return cues

    def _classify_intent(self, text: str) -> str:
        """Classify email intent using zero-shot or keyword fallback."""
        classifier = _get_classifier()
        if classifier:
            try:
                labels = ["credential theft", "financial fraud", "malware delivery",
                         "data collection", "benign communication"]
                result = classifier(text[:512], candidate_labels=labels)
                return result["labels"][0]
            except Exception:
                pass

        text_lower = text.lower()
        if any(k in text_lower for k in ["password", "login", "verify your account"]):
            return "credential theft"
        if any(k in text_lower for k in ["wire transfer", "payment", "invoice"]):
            return "financial fraud"
        if any(k in text_lower for k in ["download", "attachment", "open the file"]):
            return "malware delivery"
        return "unknown"

    @staticmethod
    def _analyze_sentiment(text: str) -> str:
        """Simple rule-based sentiment."""
        text_lower = text.lower()
        neg = ["threat", "suspended", "fraud", "illegal", "problem", "alert", "warning"]
        pos = ["congratulations", "winner", "reward", "bonus"]
        if sum(1 for w in neg if w in text_lower) > sum(1 for w in pos if w in text_lower):
            return "negative"
        if any(w in text_lower for w in pos):
            return "positive"
        return "neutral"

    @staticmethod
    def _detect_language(text: str) -> str:
        """Detect if text appears to be English (very basic heuristic)."""
        common_english = ["the", "is", "and", "you", "your", "have", "click", "please"]
        lower = text.lower()
        hits = sum(1 for w in common_english if f" {w} " in lower)
        return "en" if hits >= 2 else "unknown"

    @staticmethod
    def _detect_bec_indicators(text: str) -> List[str]:
        """Detect Business Email Compromise patterns."""
        text_lower = text.lower()
        indicators = []
        patterns = [
            ("wire_transfer_request", r"wire (transfer|the funds|payment)"),
            ("executive_impersonation", r"(ceo|president|director|executive) (request|ask|need)"),
            ("urgency_combined_with_finance", r"(urgent|immediate).{0,50}(payment|transfer|funds)"),
            ("bank_account_change", r"(change|update|new) (bank account|payment details|routing)"),
            ("vendor_fraud", r"(invoice|payment|billing) (attached|changed|updated|enclosed)"),
        ]
        for name, pattern in patterns:
            if re.search(pattern, text_lower):
                indicators.append(name)
        return indicators


# Singleton instance
nlp_analyzer = NLPAnalyzer()
