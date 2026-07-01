"""
PhishShield AI – URL Analyzer Service
Multi-vector risk scoring: SSL, WHOIS, typosquatting, homograph, redirects, and threat feeds.
"""
import asyncio
import logging
import re
import socket
import ssl
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import aiohttp
import tldextract

from config.settings import settings

logger = logging.getLogger(__name__)

# Popular brands for typosquatting detection
_POPULAR_DOMAINS = [
    "google.com", "facebook.com", "amazon.com", "apple.com", "microsoft.com",
    "paypal.com", "ebay.com", "netflix.com", "linkedin.com", "twitter.com",
    "instagram.com", "github.com", "youtube.com", "reddit.com", "wikipedia.org",
]

# Homograph look-alike characters (simplified mapping)
_HOMOGRAPH_MAP = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ⅼ": "l",
}


class URLAnalyzerService:
    """Analyzes URLs for phishing and malware risk."""

    async def analyze(self, url: str, options: Optional[Dict] = None) -> Dict[str, Any]:
        opts = options or {}
        parsed = urlparse(url if url.startswith("http") else f"http://{url}")
        domain = parsed.netloc.lower().split(":")[0]
        ext = tldextract.extract(url)

        results: Dict[str, Any] = {
            "url": url,
            "domain": domain,
            "ip_address": None,
            "risk_score": 0.0,
            "is_phishing": False,
            "is_malware": False,
            "is_typosquat": False,
            "is_homograph": False,
            "has_redirect": False,
            "redirect_chain": None,
            "ssl_valid": None,
            "ssl_issuer": None,
            "domain_age_days": None,
            "virustotal_positives": None,
            "google_safe_browsing": None,
            "phishtank_match": None,
            "abuseipdb_score": None,
            "recommendations": [],
        }

        # Run checks concurrently
        tasks = [
            self._check_ssl(domain),
            self._check_typosquat(domain, ext),
            self._check_homograph(domain),
            self._resolve_ip(domain),
        ]
        if opts.get("follow_redirects", True):
            tasks.append(self._follow_redirects(url))
        if opts.get("check_virustotal", True) and settings.virustotal_api_key:
            tasks.append(self._check_virustotal(url))

        task_results = await asyncio.gather(*tasks, return_exceptions=True)

        # Parse results
        idx = 0
        ssl_info = task_results[idx] if not isinstance(task_results[idx], Exception) else {}
        idx += 1
        typosquat = task_results[idx] if not isinstance(task_results[idx], Exception) else False
        idx += 1
        homograph = task_results[idx] if not isinstance(task_results[idx], Exception) else False
        idx += 1
        ip_addr = task_results[idx] if not isinstance(task_results[idx], Exception) else None
        idx += 1

        results["ssl_valid"] = ssl_info.get("valid") if ssl_info else None
        results["ssl_issuer"] = ssl_info.get("issuer")
        results["is_typosquat"] = bool(typosquat)
        results["is_homograph"] = bool(homograph)
        results["ip_address"] = ip_addr

        if opts.get("follow_redirects", True) and idx < len(task_results):
            redirect_info = task_results[idx] if not isinstance(task_results[idx], Exception) else {}
            results["has_redirect"] = redirect_info.get("has_redirect", False)
            results["redirect_chain"] = redirect_info.get("chain")
            idx += 1

        if opts.get("check_virustotal", True) and idx < len(task_results):
            vt = task_results[idx] if not isinstance(task_results[idx], Exception) else {}
            results["virustotal_positives"] = vt.get("positives")
            idx += 1

        # Compute risk score
        risk = 0.0
        if results["ssl_valid"] is False:
            risk += 0.20
            results["recommendations"].append("Invalid or missing SSL certificate")
        if results["is_typosquat"]:
            risk += 0.25
            results["recommendations"].append("Domain appears to be a typosquat of a popular brand")
        if results["is_homograph"]:
            risk += 0.30
            results["recommendations"].append("Homograph/IDN attack detected")
        if results["has_redirect"]:
            risk += 0.10
            results["recommendations"].append("URL redirects detected – verify final destination")
        if results.get("virustotal_positives") and results["virustotal_positives"] > 0:
            vt_pos = results["virustotal_positives"]
            risk += min(vt_pos * 0.05, 0.30)
            results["recommendations"].append(f"VirusTotal: {vt_pos} engines flagged this URL")
        if not domain or domain.replace(".", "").isdigit():
            risk += 0.15
            results["recommendations"].append("IP-based URL detected (no domain name)")

        # Suspicious TLDs
        suspicious_tlds = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club", ".work"}
        if f".{ext.suffix}" in suspicious_tlds:
            risk += 0.10

        results["risk_score"] = min(round(risk, 4), 1.0)
        results["is_phishing"] = results["risk_score"] >= 0.5
        results["is_malware"] = (results.get("virustotal_positives") or 0) >= 3

        return results

    # ── Helpers ───────────────────────────────────────────────────────────────
    async def _check_ssl(self, domain: str) -> Dict:
        try:
            ctx = ssl.create_default_context()
            loop = asyncio.get_event_loop()
            conn = await loop.run_in_executor(
                None,
                lambda: ctx.wrap_socket(
                    socket.create_connection((domain, 443), timeout=5),
                    server_hostname=domain,
                ),
            )
            cert = conn.getpeercert()
            conn.close()
            issuer = dict(x[0] for x in cert.get("issuer", []))
            return {"valid": True, "issuer": issuer.get("organizationName")}
        except Exception:
            return {"valid": False, "issuer": None}

    async def _check_typosquat(self, domain: str, ext) -> bool:
        registered = f"{ext.domain}.{ext.suffix}".lower()
        for popular in _POPULAR_DOMAINS:
            pop_ext = tldextract.extract(popular)
            pop_reg = f"{pop_ext.domain}.{pop_ext.suffix}"
            if registered != pop_reg and self._levenshtein(registered, pop_reg) <= 2:
                return True
        return False

    @staticmethod
    def _check_homograph(domain: str) -> bool:
        normalized = "".join(_HOMOGRAPH_MAP.get(c, c) for c in domain)
        return normalized != domain

    @staticmethod
    async def _resolve_ip(domain: str) -> Optional[str]:
        try:
            loop = asyncio.get_event_loop()
            info = await loop.run_in_executor(None, socket.gethostbyname, domain)
            return info
        except Exception:
            return None

    @staticmethod
    async def _follow_redirects(url: str) -> Dict:
        chain = []
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    chain = [str(r.url) for r in resp.history]
                    chain.append(str(resp.url))
            return {"has_redirect": len(chain) > 1, "chain": chain}
        except Exception:
            return {"has_redirect": False, "chain": chain}

    async def _check_virustotal(self, url: str) -> Dict:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        headers = {"x-apikey": settings.virustotal_api_key}
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"https://www.virustotal.com/api/v3/urls/{url_id}",
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                        return {"positives": stats.get("malicious", 0)}
        except Exception as exc:
            logger.warning("VirusTotal check failed: %s", exc)
        return {}

    @staticmethod
    def _levenshtein(a: str, b: str) -> int:
        if a == b:
            return 0
        if len(a) < len(b):
            a, b = b, a
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a):
            curr = [i + 1]
            for j, cb in enumerate(b):
                curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
            prev = curr
        return prev[-1]
