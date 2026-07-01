"""
PhishShield AI – Threat Intelligence Endpoints
Query external threat feeds: VirusTotal, PhishTank, AbuseIPDB, AlienVault OTX.
"""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from backend.models.user import User
from backend.api.v1.dependencies import get_current_user
from backend.services.threat_intel import ThreatIntelService

router = APIRouter()
_ti = ThreatIntelService()


class ThreatLookupResponse(BaseModel):
    indicator: str
    indicator_type: str
    risk_score: float
    verdict: str
    sources: dict
    tags: list
    first_seen: Optional[str]
    last_seen: Optional[str]


@router.get("/lookup/url", response_model=ThreatLookupResponse, summary="Lookup URL in threat feeds")
async def lookup_url(
    url: str,
    current_user: User = Depends(get_current_user),
):
    result = await _ti.lookup_url(url)
    return result


@router.get("/lookup/domain", response_model=ThreatLookupResponse, summary="Lookup domain in threat feeds")
async def lookup_domain(
    domain: str,
    current_user: User = Depends(get_current_user),
):
    result = await _ti.lookup_domain(domain)
    return result


@router.get("/lookup/ip", response_model=ThreatLookupResponse, summary="Lookup IP in threat feeds")
async def lookup_ip(
    ip: str,
    current_user: User = Depends(get_current_user),
):
    result = await _ti.lookup_ip(ip)
    return result


@router.get("/lookup/hash", response_model=ThreatLookupResponse, summary="Lookup file hash in threat feeds")
async def lookup_hash(
    hash_value: str,
    current_user: User = Depends(get_current_user),
):
    if len(hash_value) not in (32, 40, 64):
        raise HTTPException(400, "Provide MD5 (32), SHA1 (40), or SHA256 (64) hash")
    result = await _ti.lookup_hash(hash_value)
    return result


@router.get("/feeds/phishtank", summary="Query PhishTank feed")
async def query_phishtank(
    url: str,
    current_user: User = Depends(get_current_user),
):
    return await _ti.check_phishtank(url)


@router.get("/feeds/abuseipdb", summary="Query AbuseIPDB")
async def query_abuseipdb(
    ip: str,
    current_user: User = Depends(get_current_user),
):
    return await _ti.check_abuseipdb(ip)


@router.get("/feeds/otx", summary="Query AlienVault OTX")
async def query_otx(
    indicator: str,
    itype: str = "domain",
    current_user: User = Depends(get_current_user),
):
    if itype not in ("domain", "ip", "url", "hash"):
        raise HTTPException(400, "itype must be one of: domain, ip, url, hash")
    return await _ti.check_otx(indicator, itype)


@router.get("/summary", summary="Threat intelligence summary dashboard data")
async def ti_summary(current_user: User = Depends(get_current_user)):
    return await _ti.get_summary()
