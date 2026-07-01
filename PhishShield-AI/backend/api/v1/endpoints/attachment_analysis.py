"""
PhishShield AI – Attachment Analysis Endpoints
Upload and scan files for malware, macros, YARA matches, and embedded URLs.
"""
import hashlib
import json
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.connection import get_db
from backend.models.attachment import AttachmentScan
from backend.models.user import User
from backend.api.v1.dependencies import get_current_user
from backend.services.attachment_scanner import AttachmentScannerService
from config.settings import settings

router = APIRouter()
_scanner = AttachmentScannerService()

# Allowed MIME types
_ALLOWED_MIMES = {
    "application/pdf",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/zip",
    "application/x-rar-compressed",
    "application/javascript",
    "application/octet-stream",
    "text/html",
    "text/plain",
}


@router.post("/", summary="Scan file attachment for malware and phishing")
async def scan_attachment(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Upload a file for malware and phishing analysis.
    Runs YARA rules, macro detection, hash lookup against VirusTotal,
    and URL extraction.
    """
    if file.size and file.size > settings.upload_max_size:
        raise HTTPException(413, f"File too large. Max {settings.upload_max_size // 1024 // 1024} MB")

    content = await file.read()
    if len(content) > settings.upload_max_size:
        raise HTTPException(413, "File too large")

    # Compute hashes
    sha256 = hashlib.sha256(content).hexdigest()
    md5 = hashlib.md5(content).hexdigest()

    result = await _scanner.scan(
        content=content,
        filename=file.filename or "unknown",
        content_type=file.content_type,
    )

    # Persist result
    scan = AttachmentScan(
        filename=file.filename or "unknown",
        file_size=len(content),
        mime_type=file.content_type,
        sha256=sha256,
        md5=md5,
        is_malicious=result["is_malicious"],
        risk_score=result["risk_score"],
        has_macros=result["has_macros"],
        has_obfuscation=result["has_obfuscation"],
        has_embedded_url=result["has_embedded_url"],
        yara_matches=json.dumps(result["yara_matches"]),
        virustotal_positives=result.get("virustotal_positives"),
        extracted_urls=json.dumps(result.get("extracted_urls", [])),
        analysis_details=json.dumps(result),
        submitted_by=current_user.id,
    )
    db.add(scan)
    await db.flush()

    return {
        "scan_id": str(scan.id),
        "filename": file.filename,
        "sha256": sha256,
        "md5": md5,
        **result,
    }


@router.get("/{scan_id}", summary="Get attachment scan result by ID")
async def get_scan(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    from sqlalchemy import select
    result = await db.execute(select(AttachmentScan).where(AttachmentScan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan
