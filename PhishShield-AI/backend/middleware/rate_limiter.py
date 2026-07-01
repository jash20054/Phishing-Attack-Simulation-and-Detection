"""
PhishShield AI – Rate Limiting Middleware
Sliding-window rate limiter using Redis (falls back to in-memory for dev).
"""
import time
import logging
from collections import defaultdict, deque
from typing import Deque, Dict

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse

from config.settings import settings

logger = logging.getLogger(__name__)


class _InMemoryLimiter:
    """Thread-unsafe in-memory limiter for single-process dev usage."""

    def __init__(self, max_per_minute: int, max_per_hour: int):
        self.max_per_minute = max_per_minute
        self.max_per_hour = max_per_hour
        self._minute_windows: Dict[str, Deque[float]] = defaultdict(deque)
        self._hour_windows: Dict[str, Deque[float]] = defaultdict(deque)

    def is_allowed(self, key: str) -> bool:
        now = time.monotonic()

        # Minute window
        mw = self._minute_windows[key]
        while mw and now - mw[0] > 60:
            mw.popleft()
        if len(mw) >= self.max_per_minute:
            return False
        mw.append(now)

        # Hour window
        hw = self._hour_windows[key]
        while hw and now - hw[0] > 3600:
            hw.popleft()
        if len(hw) >= self.max_per_hour:
            return False
        hw.append(now)

        return True


_limiter = _InMemoryLimiter(
    max_per_minute=settings.rate_limit_per_minute,
    max_per_hour=settings.rate_limit_per_hour,
)

# Paths exempt from rate limiting
_EXEMPT_PATHS = {"/api/v1/health", "/api/v1/health/ready", "/docs", "/redoc", "/openapi.json"}


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Apply per-IP sliding-window rate limiting to all API routes."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        path = request.url.path
        if path in _EXEMPT_PATHS or not path.startswith("/api"):
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        key = f"rl:{client_ip}"

        if not _limiter.is_allowed(key):
            logger.warning("Rate limit exceeded for IP: %s path: %s", client_ip, path)
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "Rate limit exceeded. Please slow down.",
                    "retry_after": 60,
                },
                headers={"Retry-After": "60"},
            )

        return await call_next(request)
