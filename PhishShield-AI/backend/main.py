"""
PhishShield AI – FastAPI Application Entry Point
"""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse

from config.settings import settings
from backend.database.connection import init_db, close_db
from backend.api.v1.router import api_router
from backend.middleware.rate_limiter import RateLimitMiddleware
from backend.middleware.audit_logger import AuditLoggerMiddleware
from backend.middleware.security_headers import SecurityHeadersMiddleware

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler – startup and shutdown."""
    logger.info("PhishShield AI starting up...")
    await init_db()
    yield
    logger.info("PhishShield AI shutting down...")
    await close_db()


def create_application() -> FastAPI:
    application = FastAPI(
        title="PhishShield AI",
        description=(
            "Enterprise-grade AI-powered phishing simulation and detection platform. "
            "Authorized use only."
        ),
        version=settings.version,
        docs_url="/docs" if settings.debug else None,
        redoc_url="/redoc" if settings.debug else None,
        lifespan=lifespan,
    )

    # ── Middleware (order matters: outermost first) ──────────────────────────
    application.add_middleware(SecurityHeadersMiddleware)
    application.add_middleware(AuditLoggerMiddleware)
    application.add_middleware(RateLimitMiddleware)
    application.add_middleware(GZipMiddleware, minimum_size=1000)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ── Routers ──────────────────────────────────────────────────────────────
    application.include_router(api_router, prefix="/api/v1")

    # ── Static files ─────────────────────────────────────────────────────────
    try:
        application.mount("/static", StaticFiles(directory="static"), name="static")
    except RuntimeError:
        pass  # static dir may not exist in dev

    # ── Global exception handler ──────────────────────────────────────────────
    @application.exception_handler(Exception)
    async def global_exception_handler(request, exc):
        logger.exception("Unhandled exception: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"},
        )

    return application


app = create_application()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "backend.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.debug,
        log_level="debug" if settings.debug else "info",
    )
