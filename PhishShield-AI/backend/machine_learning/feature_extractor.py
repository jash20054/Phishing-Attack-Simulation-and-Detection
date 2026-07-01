"""
PhishShield AI – Feature Extractor
Extracts numerical features from URLs and emails for ML model input.
"""
import math
import re
import string
from typing import Dict, List
from urllib.parse import urlparse

import tldextract


class URLFeatureExtractor:
    """
    Extracts 20+ numerical features from a URL for phishing classification.
    All features are normalized to [0, 1] or boolean (0/1) where possible.
    """

    def extract(self, url: str) -> Dict[str, float]:
        parsed = urlparse(url if url.startswith("http") else f"http://{url}")
        domain = parsed.netloc.lower().split(":")[0]
        ext = tldextract.extract(url)
        path = parsed.path
        full = url.lower()

        features = {
            # Length-based
            "url_length": min(len(url) / 200.0, 1.0),
            "domain_length": min(len(domain) / 50.0, 1.0),
            "path_length": min(len(path) / 100.0, 1.0),
            "num_dots": min(domain.count(".") / 5.0, 1.0),
            "num_hyphens": min(domain.count("-") / 5.0, 1.0),
            "num_underscores": min(full.count("_") / 5.0, 1.0),
            "num_slashes": min(full.count("/") / 10.0, 1.0),
            "num_at_sign": float("@" in full),
            "num_double_slash": float("//" in full[7:]),  # Skip protocol //
            "num_query_params": min(full.count("=") / 5.0, 1.0),
            # Entropy (randomness)
            "domain_entropy": self._entropy(ext.domain) / 5.0,
            # Suspicious patterns
            "has_ip": float(bool(re.match(r'^\d+\.\d+\.\d+\.\d+$', domain))),
            "has_port": float(bool(parsed.port)),
            "is_https": float(parsed.scheme == "https"),
            "has_suspicious_tld": float(
                f".{ext.suffix}" in {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club"}
            ),
            "has_brand_name": self._contains_brand(full),
            "has_login_keywords": self._has_login_keywords(path + full),
            "subdomain_count": min(ext.subdomain.count(".") + (1 if ext.subdomain else 0), 5) / 5.0,
            "path_has_extension": float(
                any(path.endswith(ext_) for ext_ in [".php", ".html", ".asp", ".exe", ".zip"])
            ),
            "has_url_shortener": float(
                any(s in domain for s in ["bit.ly", "tinyurl", "t.co", "goo.gl", "ow.ly", "is.gd"])
            ),
        }
        return features

    def to_vector(self, url: str) -> List[float]:
        """Return feature values as a flat list (for model input)."""
        return list(self.extract(url).values())

    @staticmethod
    def _entropy(s: str) -> float:
        if not s:
            return 0.0
        from collections import Counter
        counts = Counter(s)
        length = len(s)
        return -sum((c / length) * math.log2(c / length) for c in counts.values())

    @staticmethod
    def _contains_brand(text: str) -> float:
        brands = ["paypal", "amazon", "apple", "microsoft", "google", "facebook",
                  "netflix", "bank", "secure", "account", "login", "signin", "verify"]
        return float(any(b in text for b in brands))

    @staticmethod
    def _has_login_keywords(text: str) -> float:
        keywords = ["login", "signin", "sign-in", "logon", "account", "auth",
                    "verify", "secure", "update", "confirm", "validate"]
        return float(any(k in text for k in keywords))


class EmailFeatureExtractor:
    """
    Extracts numerical features from email content for phishing classification.
    """

    def extract(self, data: Dict) -> Dict[str, float]:
        subject = (data.get("subject") or "").lower()
        body = (data.get("body_text") or data.get("body_html") or "").lower()
        sender = (data.get("sender") or "").lower()
        combined = f"{subject} {body}"

        features = {
            "subject_length": min(len(subject) / 100.0, 1.0),
            "body_length": min(len(body) / 5000.0, 1.0),
            "num_urls": min(len(re.findall(r'https?://', body)) / 10.0, 1.0),
            "num_exclamation": min(combined.count("!") / 10.0, 1.0),
            "num_question": min(combined.count("?") / 5.0, 1.0),
            "has_urgency": self._has_urgency(combined),
            "has_financial_keywords": self._has_financial_keywords(combined),
            "has_credential_keywords": self._has_credential_keywords(combined),
            "subject_entropy": URLFeatureExtractor._entropy(subject) / 5.0,
            "sender_domain_mismatch": self._sender_domain_mismatch(sender, body),
            "num_suspicious_links": min(
                len([u for u in re.findall(r'https?://[^\s]+', body)
                     if re.match(r'https?://\d+\.\d+\.\d+\.\d+', u)]) / 5.0, 1.0
            ),
            "has_html": float("<html" in (data.get("body_html") or "").lower()),
            "has_attachment_keywords": self._has_attachment_keywords(combined),
            "caps_ratio": self._caps_ratio(combined),
        }
        return features

    def to_vector(self, data: Dict) -> List[float]:
        return list(self.extract(data).values())

    @staticmethod
    def _has_urgency(text: str) -> float:
        keywords = ["urgent", "immediately", "act now", "expires", "limited time",
                    "account suspended", "verify now", "click here", "confirm"]
        return min(sum(1 for k in keywords if k in text) / 3.0, 1.0)

    @staticmethod
    def _has_financial_keywords(text: str) -> float:
        keywords = ["wire transfer", "payment", "invoice", "bank account",
                    "transaction", "deposit", "credit card", "billing"]
        return float(any(k in text for k in keywords))

    @staticmethod
    def _has_credential_keywords(text: str) -> float:
        keywords = ["password", "username", "login", "sign in", "credentials",
                    "social security", "ssn", "account number", "pin"]
        return float(any(k in text for k in keywords))

    @staticmethod
    def _sender_domain_mismatch(sender: str, body: str) -> float:
        if "@" not in sender:
            return 0.0
        sender_domain = sender.split("@")[-1].split(">")[0].strip()
        body_domains = re.findall(r'https?://([^/\s]+)', body)
        if not body_domains:
            return 0.0
        mismatches = sum(1 for d in body_domains if sender_domain not in d)
        return min(mismatches / max(len(body_domains), 1), 1.0)

    @staticmethod
    def _has_attachment_keywords(text: str) -> float:
        keywords = ["attached", "attachment", "see attached", "please open", "download", "open the file"]
        return float(any(k in text for k in keywords))

    @staticmethod
    def _caps_ratio(text: str) -> float:
        if not text:
            return 0.0
        letters = [c for c in text if c.isalpha()]
        if not letters:
            return 0.0
        return sum(1 for c in letters if c.isupper()) / len(letters)
