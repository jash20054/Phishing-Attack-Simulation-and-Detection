"""
PhishShield AI – Threat Intelligence Service
Aggregates data from VirusTotal, PhishTank, AbuseIPDB, AlienVault OTX.
"""
import logging
from typing import Any, Dict, Optional

import aiohttp

from config.settings import settings

logger = logging.getLogger(__name__)


class ThreatIntelService:
    """Queries external threat intelligence feeds."""

    async def lookup_url(self, url: str) -> Dict[str, Any]:
        import base64
        sources = {}
        vt = await self._virustotal_url(url)
        if vt:
            sources["virustotal"] = vt
        pt = await self.check_phishtank(url)
        if pt:
            sources["phishtank"] = pt

        risk_score = 0.0
        if vt and vt.get("malicious", 0) > 0:
            risk_score = min(vt["malicious"] / max(vt.get("total", 1), 1), 1.0)

        verdict = self._verdict(risk_score)
        return {
            "indicator": url,
            "indicator_type": "url",
            "risk_score": round(risk_score, 4),
            "verdict": verdict,
            "sources": sources,
            "tags": vt.get("tags", []) if vt else [],
            "first_seen": None,
            "last_seen": None,
        }

    async def lookup_domain(self, domain: str) -> Dict[str, Any]:
        sources = {}
        vt = await self._virustotal_domain(domain)
        if vt:
            sources["virustotal"] = vt
        risk_score = 0.0
        if vt and vt.get("malicious", 0) > 0:
            risk_score = min(vt["malicious"] / max(vt.get("total", 1), 1), 1.0)
        return {
            "indicator": domain,
            "indicator_type": "domain",
            "risk_score": round(risk_score, 4),
            "verdict": self._verdict(risk_score),
            "sources": sources,
            "tags": [],
            "first_seen": None,
            "last_seen": None,
        }

    async def lookup_ip(self, ip: str) -> Dict[str, Any]:
        sources = {}
        abuse = await self.check_abuseipdb(ip)
        if abuse:
            sources["abuseipdb"] = abuse
        vt = await self._virustotal_ip(ip)
        if vt:
            sources["virustotal"] = vt
        risk_score = 0.0
        if abuse and abuse.get("abuseConfidenceScore"):
            risk_score = abuse["abuseConfidenceScore"] / 100.0
        return {
            "indicator": ip,
            "indicator_type": "ip",
            "risk_score": round(risk_score, 4),
            "verdict": self._verdict(risk_score),
            "sources": sources,
            "tags": [],
            "first_seen": None,
            "last_seen": None,
        }

    async def lookup_hash(self, hash_value: str) -> Dict[str, Any]:
        sources = {}
        vt = await self._virustotal_file(hash_value)
        if vt:
            sources["virustotal"] = vt
        risk_score = 0.0
        if vt and vt.get("malicious", 0) > 0:
            risk_score = min(vt["malicious"] / max(vt.get("total", 1), 1), 1.0)
        return {
            "indicator": hash_value,
            "indicator_type": "hash",
            "risk_score": round(risk_score, 4),
            "verdict": self._verdict(risk_score),
            "sources": sources,
            "tags": vt.get("tags", []) if vt else [],
            "first_seen": None,
            "last_seen": None,
        }

    async def check_phishtank(self, url: str) -> Optional[Dict]:
        if not settings.phishtank_api_key:
            return None
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    "https://checkurl.phishtank.com/checkurl/",
                    data={"url": url, "format": "json", "app_key": settings.phishtank_api_key},
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    if resp.status == 200:
                        return await resp.json()
        except Exception as exc:
            logger.warning("PhishTank lookup failed: %s", exc)
        return None

    async def check_abuseipdb(self, ip: str) -> Optional[Dict]:
        if not settings.abuseipdb_api_key:
            return None
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return data.get("data")
        except Exception as exc:
            logger.warning("AbuseIPDB lookup failed: %s", exc)
        return None

    async def check_otx(self, indicator: str, itype: str) -> Optional[Dict]:
        if not settings.alienvault_otx_api_key:
            return None
        section_map = {"domain": "domain", "ip": "IPv4", "url": "url", "hash": "file"}
        section = section_map.get(itype, "domain")
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"https://otx.alienvault.com/api/v1/indicators/{section}/{indicator}/general",
                    headers={"X-OTX-API-KEY": settings.alienvault_otx_api_key},
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    if resp.status == 200:
                        return await resp.json()
        except Exception as exc:
            logger.warning("OTX lookup failed: %s", exc)
        return None

    async def get_summary(self) -> Dict:
        return {
            "configured_feeds": [
                feed for feed, key in [
                    ("virustotal", settings.virustotal_api_key),
                    ("phishtank", settings.phishtank_api_key),
                    ("abuseipdb", settings.abuseipdb_api_key),
                    ("alienvault_otx", settings.alienvault_otx_api_key),
                    ("google_safe_browsing", settings.google_safe_browsing_api_key),
                ]
                if key
            ],
            "status": "operational",
        }

    # ── VirusTotal helpers ────────────────────────────────────────────────────
    async def _virustotal_url(self, url: str) -> Optional[Dict]:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        return await self._vt_get(f"/urls/{url_id}")

    async def _virustotal_domain(self, domain: str) -> Optional[Dict]:
        return await self._vt_get(f"/domains/{domain}")

    async def _virustotal_ip(self, ip: str) -> Optional[Dict]:
        return await self._vt_get(f"/ip_addresses/{ip}")

    async def _virustotal_file(self, sha256: str) -> Optional[Dict]:
        return await self._vt_get(f"/files/{sha256}")

    @staticmethod
    async def _vt_get(path: str) -> Optional[Dict]:
        if not settings.virustotal_api_key:
            return None
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"https://www.virustotal.com/api/v3{path}",
                    headers={"x-apikey": settings.virustotal_api_key},
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                        tags = data.get("data", {}).get("attributes", {}).get("tags", [])
                        return {
                            "malicious": stats.get("malicious", 0),
                            "suspicious": stats.get("suspicious", 0),
                            "harmless": stats.get("harmless", 0),
                            "total": sum(stats.values()),
                            "tags": tags,
                        }
        except Exception as exc:
            logger.warning("VirusTotal request failed: %s", exc)
        return None

    @staticmethod
    def _verdict(score: float) -> str:
        if score >= 0.7:
            return "malicious"
        if score >= 0.4:
            return "suspicious"
        if score > 0:
            return "low_risk"
        return "benign"
