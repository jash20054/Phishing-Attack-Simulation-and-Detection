"""
PhishShield AI – Database Connection & Session Management
Supports PostgreSQL (production) and SQLite (development/testing).
"""
import logging
from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import NullPool

from config.settings import settings

logger = logging.getLogger(__name__)

# ── Engine ────────────────────────────────────────────────────────────────────
_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker | None = None


def _build_engine() -> AsyncEngine:
    url = settings.database_url
    kwargs: dict = {
        "echo": settings.debug,
        "future": True,
    }
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        kwargs["poolclass"] = NullPool
    else:
        kwargs["pool_size"] = settings.db_pool_size
        kwargs["max_overflow"] = settings.db_max_overflow
        kwargs["pool_pre_ping"] = True

    return create_async_engine(url, **kwargs)


# ── Base Model ────────────────────────────────────────────────────────────────
class Base(DeclarativeBase):
    """Declarative base for all ORM models."""
    pass


# ── Lifecycle ─────────────────────────────────────────────────────────────────
async def init_db() -> None:
    """Create engine, session factory, and all tables."""
    global _engine, _session_factory
    _engine = _build_engine()
    _session_factory = async_sessionmaker(
        bind=_engine, class_=AsyncSession, expire_on_commit=False
    )
    async with _engine.begin() as conn:
        # Import all models so metadata is populated before create_all
        import backend.models  # noqa: F401
        await conn.run_sync(Base.metadata.create_all)
    logger.info("Database initialized: %s", settings.database_url.split("@")[-1])


async def close_db() -> None:
    """Dispose engine on shutdown."""
    global _engine
    if _engine:
        await _engine.dispose()
        logger.info("Database connection pool closed.")


# ── Dependency ────────────────────────────────────────────────────────────────
async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency that yields a database session."""
    if _session_factory is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    async with _session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
