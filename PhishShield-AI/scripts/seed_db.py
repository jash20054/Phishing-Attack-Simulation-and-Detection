#!/usr/bin/env python3
"""
PhishShield AI – Database Seeder
Creates default admin user, roles, and sample data for development.

Usage:
    python scripts/seed_db.py
    python scripts/seed_db.py --env production  # skips sample threats
"""
import asyncio
import argparse
import logging
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy import select

from backend.database.connection import Base
from backend.models.user import User, Role
from backend.services.auth_service import get_password_hash
import backend.models  # noqa – registers all models

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


async def seed(env: str = "development"):
    """Run the database seeder."""
    from config.settings import settings

    db_url = settings.database_url
    engine = create_async_engine(db_url, echo=False)

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("✅ Database tables created")

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    async with session_factory() as db:
        # ── Seed Roles ────────────────────────────────────────────────────────
        roles_data = [
            {
                "name": "admin",
                "description": "Platform administrator with full access",
                "permissions": '["*"]',
            },
            {
                "name": "trainer",
                "description": "Security trainer – can manage campaigns",
                "permissions": '["campaigns:*", "reports:read"]',
            },
            {
                "name": "soc_analyst",
                "description": "SOC analyst – can analyze threats",
                "permissions": '["analyze:*", "threat_intel:*", "reports:read"]',
            },
            {
                "name": "employee",
                "description": "Employee – view-only access",
                "permissions": '["dashboard:read"]',
            },
        ]

        role_objects = {}
        for r in roles_data:
            existing = await db.execute(select(Role).where(Role.name == r["name"]))
            role = existing.scalar_one_or_none()
            if not role:
                role = Role(**r)
                db.add(role)
                await db.flush()
                logger.info("✅ Created role: %s", r["name"])
            role_objects[r["name"]] = role

        # ── Seed Admin User ───────────────────────────────────────────────────
        existing_admin = await db.execute(select(User).where(User.email == "admin@phishshield.ai"))
        if not existing_admin.scalar_one_or_none():
            admin = User(
                email="admin@phishshield.ai",
                username="admin",
                hashed_password=get_password_hash("AdminPass123!"),
                full_name="Platform Administrator",
                is_active=True,
                is_verified=True,
                role_id=role_objects["admin"].id,
                department="Security",
            )
            db.add(admin)
            logger.info("✅ Created admin user: admin@phishshield.ai / AdminPass123!")

        # ── Seed Demo Users ───────────────────────────────────────────────────
        demo_users = [
            {"email": "analyst@phishshield.ai", "username": "analyst",
             "full_name": "SOC Analyst", "role": "soc_analyst", "dept": "Security Operations"},
            {"email": "trainer@phishshield.ai", "username": "trainer",
             "full_name": "Security Trainer", "role": "trainer", "dept": "IT Security"},
            {"email": "employee@phishshield.ai", "username": "employee",
             "full_name": "John Employee", "role": "employee", "dept": "Finance"},
        ]

        for u in demo_users:
            existing = await db.execute(select(User).where(User.email == u["email"]))
            if not existing.scalar_one_or_none():
                user = User(
                    email=u["email"],
                    username=u["username"],
                    hashed_password=get_password_hash("DemoPass123!"),
                    full_name=u["full_name"],
                    is_active=True,
                    is_verified=True,
                    role_id=role_objects[u["role"]].id,
                    department=u["dept"],
                )
                db.add(user)
                logger.info("✅ Created user: %s", u["email"])

        await db.commit()

    await engine.dispose()
    logger.info("🎉 Database seeding complete!")
    logger.info("")
    logger.info("Default credentials:")
    logger.info("  Admin:    admin@phishshield.ai    / AdminPass123!")
    logger.info("  Analyst:  analyst@phishshield.ai  / DemoPass123!")
    logger.info("  Trainer:  trainer@phishshield.ai  / DemoPass123!")
    logger.info("  Employee: employee@phishshield.ai / DemoPass123!")


def main():
    parser = argparse.ArgumentParser(description="PhishShield AI – Database Seeder")
    parser.add_argument("--env", default="development", choices=["development", "production"])
    args = parser.parse_args()
    asyncio.run(seed(env=args.env))


if __name__ == "__main__":
    main()
