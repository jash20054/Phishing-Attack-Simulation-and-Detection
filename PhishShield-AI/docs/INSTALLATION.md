# PhishShield AI – Installation Guide

## Prerequisites

| Requirement | Version | Notes |
|-------------|---------|-------|
| Docker | 24+ | Required for containerized deployment |
| Docker Compose | 2.20+ | Included with Docker Desktop |
| Python | 3.11+ | For local development |
| Node.js | 18+ | For frontend development |
| Git | Any | Source code management |

---

## Quick Start (Docker – Recommended)

```bash
# 1. Clone the repository
git clone https://github.com/yourorg/PhishShield-AI.git
cd PhishShield-AI

# 2. Copy environment file and configure
cp config/.env.example config/.env
# Edit config/.env with your API keys (see Environment Variables section)

# 3. Generate SSL certificates (development only)
bash scripts/generate_ssl.sh

# 4. Start all services
docker compose up --build

# 5. Seed the database with default users
docker compose exec backend python scripts/seed_db.py
```

Access the platform:
- **Frontend Dashboard**: http://localhost:3000
- **API Documentation**: http://localhost:8000/docs
- **Celery Flower**: http://localhost:5555

Default credentials after seeding:
```
Admin:    admin@phishshield.ai    / AdminPass123!
Analyst:  analyst@phishshield.ai  / DemoPass123!
Trainer:  trainer@phishshield.ai  / DemoPass123!
```

> ⚠️ Change all default passwords immediately in production.

---

## Local Development Setup

### Backend

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate          # Linux/Mac
venv\Scripts\activate             # Windows

# Install dependencies
pip install -r requirements.txt

# Download spaCy model
python -m spacy download en_core_web_sm

# Copy and configure environment
cp config/.env.example config/.env

# Start PostgreSQL and Redis (or use Docker)
docker compose up postgres redis -d

# Initialize database
python -c "import asyncio; from backend.database.connection import init_db; asyncio.run(init_db())"

# Seed database
python scripts/seed_db.py

# Start API server
uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000

# Start Celery worker (new terminal)
celery -A backend.tasks.celery_app worker --loglevel=info

# Start Celery beat (new terminal)
celery -A backend.tasks.celery_app beat --loglevel=info
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Frontend development server: http://localhost:5173

### Run Tests

```bash
# Backend tests
pytest tests/ -v --asyncio-mode=auto

# With coverage
pytest tests/ --cov=backend --cov-report=html

# Frontend tests
cd frontend && npm test
```

### Train ML Models

```bash
# Uses sample datasets in datasets/ directory
python scripts/train_models.py

# Train specific model
python scripts/train_models.py --model url
python scripts/train_models.py --model email
```

---

## Environment Variables

Edit `config/.env` with your values:

### Required

| Variable | Description |
|----------|-------------|
| `SECRET_KEY` | App secret key (min 32 chars, random) |
| `JWT_SECRET_KEY` | JWT signing key (min 32 chars, random) |
| `DATABASE_URL` | PostgreSQL connection string |

### Optional (Threat Intelligence)

| Variable | Source | Free Tier |
|----------|--------|-----------|
| `VIRUSTOTAL_API_KEY` | [virustotal.com](https://virustotal.com) | 500 lookups/day |
| `GOOGLE_SAFE_BROWSING_API_KEY` | [console.cloud.google.com](https://console.cloud.google.com) | Yes |
| `ABUSEIPDB_API_KEY` | [abuseipdb.com](https://abuseipdb.com) | 1000/day |
| `PHISHTANK_API_KEY` | [phishtank.org](https://phishtank.org) | Yes |
| `ALIENVAULT_OTX_API_KEY` | [otx.alienvault.com](https://otx.alienvault.com) | Yes |

### Optional (Notifications)

| Variable | Description |
|----------|-------------|
| `SLACK_WEBHOOK_URL` | Slack incoming webhook URL |
| `TEAMS_WEBHOOK_URL` | Microsoft Teams webhook URL |
| `TELEGRAM_BOT_TOKEN` | Telegram bot token |
| `TELEGRAM_CHAT_ID` | Telegram chat ID |
| `DISCORD_WEBHOOK_URL` | Discord webhook URL |
| `SMTP_HOST/USER/PASSWORD` | Email alert SMTP settings |

### Optional (AI Assistant)

| Variable | Description |
|----------|-------------|
| `OPENAI_API_KEY` | OpenAI API key for GPT-4o-mini |

Without this key, the assistant uses a built-in knowledge base fallback.

---

## Production Deployment

### Security Checklist

- [ ] Change all default passwords
- [ ] Set strong random `SECRET_KEY` and `JWT_SECRET_KEY`
- [ ] Use CA-signed SSL certificates (not self-signed)
- [ ] Enable Redis authentication (`requirepass`)
- [ ] Set `DEBUG=false`
- [ ] Configure proper CORS origins
- [ ] Set up database backups
- [ ] Enable PostgreSQL SSL
- [ ] Review and restrict RBAC permissions
- [ ] Set up log aggregation (ELK, Datadog, etc.)
- [ ] Configure alerting thresholds

### Scaling

```bash
# Scale backend workers
docker compose up --scale backend=3 -d

# Scale Celery workers
docker compose up --scale celery_worker=4 -d
```

### Database Migrations

```bash
# Apply migrations
docker compose exec backend alembic upgrade head

# Create a new migration
docker compose exec backend alembic revision --autogenerate -m "your_description"
```

---

## Troubleshooting

### Backend won't start

```bash
# Check logs
docker compose logs backend

# Common causes:
# - Database not ready: wait 10-15s and retry
# - Wrong DATABASE_URL: verify credentials
# - Missing .env file: cp config/.env.example config/.env
```

### Celery tasks not running

```bash
# Check worker logs
docker compose logs celery_worker

# Verify Redis connection
docker compose exec redis redis-cli ping
```

### Frontend build fails

```bash
cd frontend
rm -rf node_modules package-lock.json
npm install
npm run build
```
