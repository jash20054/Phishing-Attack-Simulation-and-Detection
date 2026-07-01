"""
PhishShield AI – Health Check Endpoints
"""
from datetime import datetime, timezone

from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()


class HealthResponse(BaseModel):
    status: str
    timestamp: datetime
    version: str
    service: str


@router.get("/", response_model=HealthResponse, summary="Liveness probe")
async def health_check():
    """Returns 200 OK when the service is alive."""
    from config.settings import settings
    return HealthResponse(
        status="ok",
        timestamp=datetime.now(tz=timezone.utc),
        version=settings.version,
        service=settings.app_name,
    )


@router.get("/ready", summary="Readiness probe")
async def readiness_check():
    """Checks database connectivity and returns readiness status."""
    from backend.database.connection import _engine
    checks: dict = {}

    # DB check
    try:
        if _engine:
            async with _engine.connect() as conn:
                await conn.execute(__import__("sqlalchemy").text("SELECT 1"))
            checks["database"] = "ok"
        else:
            checks["database"] = "not_initialized"
    except Exception as exc:
        checks["database"] = f"error: {exc}"

    all_ok = all(v == "ok" for v in checks.values())
    return {
        "status": "ready" if all_ok else "degraded",
        "checks": checks,
        "timestamp": datetime.now(tz=timezone.utc),
    }
