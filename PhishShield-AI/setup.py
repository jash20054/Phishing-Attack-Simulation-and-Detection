"""
PhishShield AI – Package Setup
Allows installing the backend as a Python package for testing and CLI tools.
"""
from setuptools import setup, find_packages

setup(
    name="phishshield-ai",
    version="1.0.0",
    description="Intelligent Phishing Simulation & Detection Platform",
    author="PhishShield AI Team",
    license="MIT",
    packages=find_packages(exclude=["tests*", "frontend*", "scripts*"]),
    python_requires=">=3.11",
    install_requires=[
        "fastapi>=0.104.1",
        "uvicorn[standard]>=0.24.0",
        "sqlalchemy[asyncio]>=2.0.23",
        "pydantic>=2.5.2",
        "pydantic-settings>=2.1.0",
        "python-jose[cryptography]>=3.3.0",
        "passlib[bcrypt]>=1.7.4",
        "aiohttp>=3.9.1",
        "celery>=5.3.6",
        "redis>=5.0.1",
    ],
    extras_require={
        "ml": [
            "scikit-learn>=1.3.2",
            "xgboost>=2.0.2",
            "numpy>=1.26.2",
        ],
        "nlp": [
            "spacy>=3.7.2",
        ],
        "dev": [
            "pytest>=7.4.0",
            "pytest-asyncio>=0.23.0",
            "pytest-cov>=4.1.0",
            "httpx>=0.25.2",
            "aiosqlite>=0.19.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "phishshield-seed=scripts.seed_db:main",
            "phishshield-train=scripts.train_models:main",
            "phishshield-health=scripts.health_check:main",
        ]
    },
)
