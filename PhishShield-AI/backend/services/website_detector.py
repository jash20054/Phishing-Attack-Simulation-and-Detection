"""
PhishShield AI – Fake Website / Visual Clone Detector
Detects brand impersonation, fake login forms, credential harvesting pages,
suspicious JavaScript, and visual cloning indicators.
"""
import asyncio
import hashlib
import logging
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import aiohttp

logger = logging.getLogger(__name__)

# Known brand markers — logo URLs, favicon hashes, CSS classes
_BRAND_SIGNATURES: Dict[str, Dict[str, List[str]]] = {
    "paypal": {
        "keywords": ["paypal", "pay pal", "paypal.com"],
        "css_patterns": ["paypal-logo", "paypal-button", "pp-logo"],
        "title_patterns": ["paypal"],
    },
    "microsoft": {
        "keywords": ["microsoft", "outlook", "office 365", "azure", "windows"],
        "css_patterns": ["ms-logo", "microsoft-logo", "fluent-icon"],
        "title_patterns": ["microsoft", "outlook", "sign in to your account"],
    },
    "google": {
        "keywords": ["google account", "gmail", "google sign-in"],
        "css_patterns": ["google-logo", "goog-logo"],
        "title_patterns": ["google", "sign in – google accounts"],
    },
    "amazon": {
        "keywords": ["amazon", "aws", "prime", "amazon.com"],
        "css_patterns": ["nav-logo", "amazon-logo"],
        "title_patterns": ["amazon", "amazon.com"],
    },
    "apple": {
        "keywords": ["apple id", "icloud", "apple.com"],
        "css_patterns": ["apple-logo", "ac-gf"],
        "title_patterns": ["apple id", "icloud", "sign in"],
    },
    "facebook": {
        "keywords": ["facebook", "meta", "fb.com"],
        "css_patterns": ["fb-logo", "_logo"],
        "title_patterns": ["facebook", "log into facebook"],
    },
    "netflix": {
        "keywords": ["netflix", "sign in to netflix"],
        "css_patterns": ["nfLogo", "netflix-logo"],
        "title_patterns": ["netflix"],
    },
}

# Indicators of credential harvesting forms
_CREDENTIAL_FORM_PATTERNS = [
    r'<input[^>]+type=["\']password["\']',
    r'<input[^>]+name=["\']password["\']',
    r'<input[^>]+name=["\']passwd["\']',
    r'<input[^>]+name=["\']pass["\']',
    r'<input[^>]+type=["\']text["\'][^>]+name=["\'](?:user|email|login|account)',
]

# Suspicious JavaScript patterns
_SUSPICIOUS_JS_PATTERNS = [
    r'document\.cookie\s*=',
    r'XMLHttpRequest|fetch\(',  # Data exfiltration
    r'navigator\.credentials',
    r'localStorage\.setItem|sessionStorage\.setItem',
    r'window\.location\s*=',
    r'eval\s*\(',
    r'atob\s*\(',            # Base64 decode
    r'String\.fromCharCode',
]

# Hidden form / iframe patterns
_HIDDEN_FORM_PATTERNS = [
    r'display\s*:\s*none',
    r'visibility\s*:\s*hidden',
    r'opacity\s*:\s*0',
    r'height\s*:\s*0',
    r'<iframe[^>]+src',
]


class WebsiteDetectorService:
    """
    Analyzes websites for brand impersonation, fake login forms,
    credential harvesting, and visual cloning.
    """

    async def analyze_url(self, url: str) -> Dict[str, Any]:
        """
        Fetch and analyze a website URL for phishing indicators.

        Returns a comprehensive risk assessment with detected brand,
        attack type, and specific indicators found.
        """
        result: Dict[str, Any] = {
            "url": url,
            "domain": urlparse(url).netloc,
            "risk_score": 0.0,
            "is_phishing": False,
            "detected_brand": None,
            "attack_type": None,
            "has_login_form": False,
            "has_credential_harvesting": False,
            "has_suspicious_js": False,
            "has_hidden_forms": False,
            "has_external_scripts": False,
            "has_iframe_abuse": False,
            "impersonation_confidence": 0.0,
            "indicators": [],
            "recommendations": [],
        }

        html = await self._fetch_html(url)
        if not html:
            result["indicators"].append("Could not fetch page content")
            return result

        # Run all detection checks concurrently
        checks = await asyncio.gather(
            self._detect_brand_impersonation(html, url),
            self._detect_credential_harvesting(html),
            self._detect_suspicious_js(html),
            self._detect_hidden_elements(html),
            self._detect_external_scripts(html, url),
            self._detect_iframe_abuse(html),
            return_exceptions=True,
        )

        brand_result = checks[0] if not isinstance(checks[0], Exception) else {}
        cred_result = checks[1] if not isinstance(checks[1], Exception) else {}
        js_result = checks[2] if not isinstance(checks[2], Exception) else {}
        hidden_result = checks[3] if not isinstance(checks[3], Exception) else {}
        ext_scripts = checks[4] if not isinstance(checks[4], Exception) else {}
        iframe_result = checks[5] if not isinstance(checks[5], Exception) else {}

        # Apply results
        result["detected_brand"] = brand_result.get("brand")
        result["impersonation_confidence"] = brand_result.get("confidence", 0.0)
        result["has_login_form"] = cred_result.get("has_login_form", False)
        result["has_credential_harvesting"] = cred_result.get("is_harvester", False)
        result["has_suspicious_js"] = js_result.get("has_suspicious", False)
        result["has_hidden_forms"] = hidden_result.get("has_hidden", False)
        result["has_external_scripts"] = ext_scripts.get("has_external", False)
        result["has_iframe_abuse"] = iframe_result.get("has_iframe", False)
        result["indicators"] = (
            brand_result.get("indicators", [])
            + cred_result.get("indicators", [])
            + js_result.get("indicators", [])
            + hidden_result.get("indicators", [])
            + ext_scripts.get("indicators", [])
            + iframe_result.get("indicators", [])
        )

        # Score calculation
        risk = 0.0
        if result["detected_brand"]:
            risk += result["impersonation_confidence"] * 0.35
            result["attack_type"] = "brand_impersonation"
            result["recommendations"].append(
                f"This page impersonates {result['detected_brand']} — do NOT enter credentials"
            )
        if result["has_credential_harvesting"]:
            risk += 0.30
            result["attack_type"] = result.get("attack_type") or "credential_harvesting"
            result["recommendations"].append("Credential harvesting form detected")
        if result["has_suspicious_js"]:
            risk += 0.15
            result["recommendations"].append("Suspicious JavaScript patterns found")
        if result["has_hidden_forms"]:
            risk += 0.10
            result["recommendations"].append("Hidden form elements detected")
        if result["has_iframe_abuse"]:
            risk += 0.10
            result["recommendations"].append("Iframe abuse pattern detected")
        if result["has_external_scripts"]:
            risk += 0.05

        result["risk_score"] = min(round(risk, 4), 1.0)
        result["is_phishing"] = result["risk_score"] >= 0.4

        return result

    async def analyze_html(self, html: str, source_url: str = "") -> Dict[str, Any]:
        """Analyze provided HTML directly (for testing or offline analysis)."""
        return await self._analyze_html_content(html, source_url)

    # ── Private helpers ───────────────────────────────────────────────────────

    @staticmethod
    async def _fetch_html(url: str, timeout: int = 15) -> Optional[str]:
        """Fetch page HTML with a browser-like User-Agent."""
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    url,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=timeout),
                    allow_redirects=True,
                    ssl=False,
                ) as resp:
                    if resp.status == 200:
                        return await resp.text(errors="replace")
        except Exception as exc:
            logger.debug("Failed to fetch %s: %s", url, exc)
        return None

    @staticmethod
    async def _detect_brand_impersonation(html: str, url: str) -> Dict[str, Any]:
        """Detect if the page impersonates a known brand."""
        html_lower = html.lower()
        url_lower = url.lower()
        domain = urlparse(url).netloc.lower()

        best_brand = None
        best_score = 0.0
        indicators = []

        for brand, sigs in _BRAND_SIGNATURES.items():
            score = 0.0
            # Check URL for brand name (but not if the actual brand domain)
            if any(kw in url_lower for kw in sigs["keywords"]):
                # Is this actually the brand's domain?
                legit_domains = [f"{brand}.com", f"www.{brand}.com", f"accounts.{brand}.com"]
                if not any(d in domain for d in legit_domains):
                    score += 0.5
                    indicators.append(f"Brand keyword '{brand}' in URL but not on official domain")

            # Check HTML content for brand markers
            kw_hits = sum(1 for kw in sigs["keywords"] if kw in html_lower)
            if kw_hits > 0:
                score += min(kw_hits * 0.15, 0.4)

            # Check CSS class names
            css_hits = sum(1 for p in sigs["css_patterns"] if p in html_lower)
            if css_hits > 0:
                score += min(css_hits * 0.1, 0.2)

            # Check page title
            title_match = re.search(r"<title[^>]*>(.*?)</title>", html_lower, re.DOTALL)
            if title_match:
                title = title_match.group(1)
                if any(p in title for p in sigs["title_patterns"]):
                    score += 0.2

            if score > best_score:
                best_score = score
                best_brand = brand

        return {
            "brand": best_brand if best_score >= 0.4 else None,
            "confidence": round(min(best_score, 1.0), 4),
            "indicators": indicators,
        }

    @staticmethod
    async def _detect_credential_harvesting(html: str) -> Dict[str, Any]:
        """Detect credential harvesting form patterns."""
        html_lower = html.lower()
        indicators = []

        # Check for login form elements
        has_password_field = bool(re.search(r'type=["\']password["\']', html, re.IGNORECASE))
        has_login_form = bool(re.search(
            r'<form[^>]*(?:action|method)[^>]*>.*?(?:login|signin|password)',
            html_lower, re.DOTALL
        ))

        # Check credential harvesting patterns
        harv_matches = [p for p in _CREDENTIAL_FORM_PATTERNS if re.search(p, html, re.IGNORECASE)]
        if harv_matches:
            indicators.append(f"Credential form detected ({len(harv_matches)} patterns)")

        # Check for POST action to external domain
        form_actions = re.findall(r'<form[^>]+action=["\']([^"\']+)["\']', html, re.IGNORECASE)
        external_actions = [a for a in form_actions if a.startswith("http") and "localhost" not in a]
        if external_actions:
            indicators.append(f"Form submits to external URL: {external_actions[0][:50]}")

        return {
            "has_login_form": has_password_field or has_login_form,
            "is_harvester": bool(harv_matches) and has_password_field,
            "indicators": indicators,
        }

    @staticmethod
    async def _detect_suspicious_js(html: str) -> Dict[str, Any]:
        """Detect suspicious JavaScript patterns."""
        indicators = []
        matches = [p for p in _SUSPICIOUS_JS_PATTERNS if re.search(p, html, re.IGNORECASE)]
        for p in matches:
            indicators.append(f"Suspicious JS: {p[:40]}")
        return {
            "has_suspicious": len(matches) >= 2,
            "indicators": indicators[:5],  # Cap at 5 for brevity
        }

    @staticmethod
    async def _detect_hidden_elements(html: str) -> Dict[str, Any]:
        """Detect hidden forms or elements used for cloaking."""
        indicators = []
        hidden_matches = [p for p in _HIDDEN_FORM_PATTERNS if re.search(p, html, re.IGNORECASE)]
        if hidden_matches:
            indicators.append(f"Hidden element patterns found ({len(hidden_matches)})")
        return {
            "has_hidden": len(hidden_matches) >= 2,
            "indicators": indicators,
        }

    @staticmethod
    async def _detect_external_scripts(html: str, base_url: str) -> Dict[str, Any]:
        """Detect loading of scripts from external domains."""
        base_domain = urlparse(base_url).netloc
        scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE)
        external = [s for s in scripts if s.startswith("http") and base_domain not in s]
        indicators = []
        if len(external) > 3:
            indicators.append(f"{len(external)} external scripts loaded")
        return {
            "has_external": bool(external),
            "indicators": indicators,
        }

    @staticmethod
    async def _detect_iframe_abuse(html: str) -> Dict[str, Any]:
        """Detect iframe abuse — hidden iframes loading external content."""
        iframes = re.findall(r'<iframe[^>]*>', html, re.IGNORECASE)
        suspicious = [
            f for f in iframes
            if re.search(r'(?:display\s*:\s*none|visibility\s*:\s*hidden|height\s*:\s*[01]px)', f, re.IGNORECASE)
        ]
        indicators = []
        if suspicious:
            indicators.append(f"{len(suspicious)} hidden iframe(s) detected")
        return {
            "has_iframe": bool(suspicious),
            "indicators": indicators,
        }

    async def _analyze_html_content(self, html: str, source_url: str) -> Dict[str, Any]:
        """Shared HTML analysis logic for both URL and direct HTML input."""
        result: Dict[str, Any] = {
            "url": source_url,
            "domain": urlparse(source_url).netloc if source_url else "",
            "risk_score": 0.0,
            "is_phishing": False,
            "detected_brand": None,
            "attack_type": None,
            "has_login_form": False,
            "has_credential_harvesting": False,
            "has_suspicious_js": False,
            "has_hidden_forms": False,
            "has_external_scripts": False,
            "has_iframe_abuse": False,
            "impersonation_confidence": 0.0,
            "indicators": [],
            "recommendations": [],
        }

        brand_r = await self._detect_brand_impersonation(html, source_url)
        cred_r = await self._detect_credential_harvesting(html)
        js_r = await self._detect_suspicious_js(html)
        hidden_r = await self._detect_hidden_elements(html)
        ext_r = await self._detect_external_scripts(html, source_url)
        iframe_r = await self._detect_iframe_abuse(html)

        result.update({
            "detected_brand": brand_r.get("brand"),
            "impersonation_confidence": brand_r.get("confidence", 0.0),
            "has_login_form": cred_r.get("has_login_form", False),
            "has_credential_harvesting": cred_r.get("is_harvester", False),
            "has_suspicious_js": js_r.get("has_suspicious", False),
            "has_hidden_forms": hidden_r.get("has_hidden", False),
            "has_external_scripts": ext_r.get("has_external", False),
            "has_iframe_abuse": iframe_r.get("has_iframe", False),
            "indicators": (
                brand_r.get("indicators", []) + cred_r.get("indicators", [])
                + js_r.get("indicators", []) + hidden_r.get("indicators", [])
            ),
        })

        risk = 0.0
        if result["detected_brand"]: risk += result["impersonation_confidence"] * 0.35
        if result["has_credential_harvesting"]: risk += 0.30
        if result["has_suspicious_js"]: risk += 0.15
        if result["has_hidden_forms"]: risk += 0.10
        if result["has_iframe_abuse"]: risk += 0.10

        result["risk_score"] = min(round(risk, 4), 1.0)
        result["is_phishing"] = result["risk_score"] >= 0.4
        return result
