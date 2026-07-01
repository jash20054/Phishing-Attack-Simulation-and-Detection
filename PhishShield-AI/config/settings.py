"""
PhishShield AI – Application Settings
Centralized configuration management using Pydantic Settings.
"""
from functools import lru_cache
from typing import List, Optional
from pydantic_settings import BaseSettings
from pydantic import validator
import json


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Application
    app_name: str = "PhishShield-AI"
    app_env: str = "development"
    secret_key: str = "change-me-in-production"
    debug: bool = False
    version: str = "1.0.0"

    # Database
    database_url: str = "postgresql+asyncpg://phishuser:phishpass@localhost:5432/phishdb"
    sqlite_url: str = "sqlite+aiosqlite:///./phishdb.sqlite"
    db_pool_size: int = 10
    db_max_overflow: int = 20

    # Redis / Celery
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"

    # JWT
    jwt_secret_key: str = "change-me-in-production"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7

    # Threat Intelligence APIs
    virustotal_api_key: Optional[str] = None
    google_safe_browsing_api_key: Optional[str] = None
    abuseipdb_api_key: Optional[str] = None
    phishtank_api_key: Optional[str] = None
    alienvault_otx_api_key: Optional[str] = None

    # Email
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: Optional[str] = None
    smtp_password: Optional[str] = None
    email_from: str = "noreply@phishshield.ai"

    # Notifications
    slack_webhook_url: Optional[str] = None
    discord_webhook_url: Optional[str] = None
    telegram_bot_token: Optional[str] = None
    telegram_chat_id: Optional[str] = None
    teams_webhook_url: Optional[str] = None

    # AI / ML
    openai_api_key: Optional[str] = None
    ml_model_path: str = "./backend/machine_learning/models"

    # Frontend
    frontend_url: str = "http://localhost:3000"
    cors_origins: List[str] = ["http://localhost:3000"]

    # Storage
    upload_max_size: int = 52428800  # 50MB
    upload_dir: str = "./uploads"

    # Rate Limiting
    rate_limit_per_minute: int = 60
    rate_limit_per_hour: int = 1000

    # Celery tuning
    celery_workers: int = 4
    celery_max_tasks_per_child: int = 100

    @validator("cors_origins", pre=True)
    def parse_cors_origins(cls, v):
        if isinstance(v, str):
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                return [v]
        return v

    class Config:
        env_file = "config/.env"
        env_file_encoding = "utf-8"
        case_sensitive = False


@lru_cache()
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()


settings = get_settings()
