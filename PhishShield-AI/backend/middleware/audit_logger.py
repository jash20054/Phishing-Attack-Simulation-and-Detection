"""
PhishShield AI – Audit Logger Middleware
Logs every API request with method, path, status, latency, and client IP.
"""
import logging
import time
import uuid

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

logger = logging.getLogger("audit")

_SKIP_PATHS = {"/api/v1/health", "/docs", "/redoc", "/openapi.json", "/static"}


class AuditLoggerMiddleware(BaseHTTPMiddleware):
    """Structured audit logging for all API requests."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        path = request.url.path

        # Skip non-API and static paths
        if any(path.startswith(skip) for skip in _SKIP_PATHS):
            return await call_next(request)

        request_id = str(uuid.uuid4())[:8]
        client_ip = request.client.host if request.client else "unknown"
        user_agent = request.headers.get("user-agent", "")
        start = time.perf_counter()

        response = await call_next(request)

        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        status = response.status_code

        logger.info(
            "rid=%s method=%s path=%s status=%d latency=%sms ip=%s ua=%s",
            request_id,
            request.method,
            path,
            status,
            latency_ms,
            client_ip,
            user_agent[:80],
        )

        # Attach request ID header to response
        response.headers["X-Request-ID"] = request_id
        return response
