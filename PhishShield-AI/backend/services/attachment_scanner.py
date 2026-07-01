"""
PhishShield AI – Attachment Scanner Service
YARA rule matching, macro detection, embedded URL extraction, and VirusTotal hash lookup.
"""
import asyncio
import io
import logging
import re
import zipfile
from typing import Any, Dict, List, Optional

import aiohttp

from config.settings import settings

logger = logging.getLogger(__name__)

# Suspicious patterns in document macros / scripts
_MACRO_PATTERNS = [
    rb"AutoOpen", rb"AutoExec", rb"Document_Open",
    rb"Shell\(", rb"CreateObject", rb"WScript",
    rb"powershell", rb"cmd\.exe", rb"regsvr32",
    rb"mshta", rb"certutil", rb"bitsadmin",
]

_OBFUSCATION_PATTERNS = [
    rb"Chr\(\d+\)", rb"\\x[0-9a-fA-F]{2}", rb"Base64",
    rb"eval\(", rb"exec\(", rb"fromCharCode",
]


class AttachmentScannerService:
    """Scans file attachments for malware and phishing indicators."""

    async def scan(
        self,
        content: bytes,
        filename: str = "unknown",
        content_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "is_malicious": False,
            "risk_score": 0.0,
            "has_macros": False,
            "has_obfuscation": False,
            "has_embedded_url": False,
            "yara_matches": [],
            "virustotal_positives": None,
            "extracted_urls": [],
            "recommendations": [],
        }

        # Run checks concurrently
        tasks = [
            self._check_macros(content),
            self._check_obfuscation(content),
            self._extract_urls(content),
            self._run_yara(content),
        ]
        task_results = await asyncio.gather(*tasks, return_exceptions=True)

        has_macros = task_results[0] if not isinstance(task_results[0], Exception) else False
        has_obfuscation = task_results[1] if not isinstance(task_results[1], Exception) else False
        urls = task_results[2] if not isinstance(task_results[2], Exception) else []
        yara_matches = task_results[3] if not isinstance(task_results[3], Exception) else []

        result["has_macros"] = has_macros
        result["has_obfuscation"] = has_obfuscation
        result["extracted_urls"] = urls
        result["has_embedded_url"] = bool(urls)
        result["yara_matches"] = yara_matches

        # Score
        risk = 0.0
        if has_macros:
            risk += 0.25
            result["recommendations"].append("Macros detected – macro execution could be malicious")
        if has_obfuscation:
            risk += 0.20
            result["recommendations"].append("Code obfuscation detected")
        if yara_matches:
            risk += min(0.15 * len(yara_matches), 0.40)
            result["recommendations"].append(f"YARA rules matched: {', '.join(yara_matches)}")
        if urls:
            risk += min(0.05 * len(urls), 0.15)
            result["recommendations"].append(f"{len(urls)} embedded URL(s) found – verify destinations")

        # VirusTotal hash check (optional)
        import hashlib
        sha256 = hashlib.sha256(content).hexdigest()
        vt_result = await self._virustotal_hash_lookup(sha256)
        if vt_result is not None:
            result["virustotal_positives"] = vt_result
            if vt_result > 0:
                risk += min(vt_result * 0.05, 0.30)
                result["recommendations"].append(
                    f"VirusTotal: {vt_result} engine(s) flagged this file hash"
                )

        result["risk_score"] = min(round(risk, 4), 1.0)
        result["is_malicious"] = result["risk_score"] >= 0.5 or bool(yara_matches)

        return result

    # ── Helpers ───────────────────────────────────────────────────────────────
    @staticmethod
    async def _check_macros(content: bytes) -> bool:
        """Check for VBA/macro patterns in Office documents or scripts."""
        # Office Open XML (.docx/.xlsx) are ZIP archives
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                for name in zf.namelist():
                    if "vba" in name.lower() or "macro" in name.lower():
                        return True
                    data = zf.read(name)
                    if any(re.search(p, data, re.IGNORECASE) for p in _MACRO_PATTERNS):
                        return True
        except zipfile.BadZipFile:
            pass

        # Raw script/binary check
        return any(re.search(p, content, re.IGNORECASE) for p in _MACRO_PATTERNS)

    @staticmethod
    async def _check_obfuscation(content: bytes) -> bool:
        return any(re.search(p, content, re.IGNORECASE) for p in _OBFUSCATION_PATTERNS)

    @staticmethod
    async def _extract_urls(content: bytes) -> List[str]:
        text = content.decode("utf-8", errors="replace")
        return list(set(re.findall(r'https?://[^\s"\'<>]{5,}', text)))

    @staticmethod
    async def _run_yara(content: bytes) -> List[str]:
        """Run YARA rules if yara-python is installed."""
        try:
            import yara
            import os
            rules_dir = os.path.join("backend", "security", "yara_rules")
            if not os.path.isdir(rules_dir):
                return []
            filepaths = {
                f.stem: os.path.join(rules_dir, f.name)
                for f in __import__("pathlib").Path(rules_dir).glob("*.yar")
            }
            if not filepaths:
                return []
            rules = yara.compile(filepaths=filepaths)
            matches = rules.match(data=content)
            return [m.rule for m in matches]
        except ImportError:
            logger.debug("yara-python not installed, skipping YARA scan")
            return []
        except Exception as exc:
            logger.warning("YARA scan error: %s", exc)
            return []

    @staticmethod
    async def _virustotal_hash_lookup(sha256: str) -> Optional[int]:
        if not settings.virustotal_api_key:
            return None
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"https://www.virustotal.com/api/v3/files/{sha256}",
                    headers={"x-apikey": settings.virustotal_api_key},
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                        return stats.get("malicious", 0)
                    elif resp.status == 404:
                        return 0
        except Exception as exc:
            logger.warning("VirusTotal hash lookup failed: %s", exc)
        return None
