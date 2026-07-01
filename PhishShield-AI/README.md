# PhishShield AI – Intelligent Phishing Simulation & Detection Platform

![Python](https://img.shields.io/badge/Python-3.11-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.104-green)
![React](https://img.shields.io/badge/React-18-blue)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Docker](https://img.shields.io/badge/Docker-Ready-blue)

## Overview

PhishShield AI is an enterprise-grade, AI-powered platform for:
- **Phishing Awareness Campaigns** – Authorized simulation for security training
- **Email Phishing Detection** – ML/NLP-based analysis
- **URL Risk Analysis** – Typosquatting, homograph, redirect detection
- **Fake Website Detection** – Visual similarity & brand impersonation
- **Attachment Malware Scanning** – YARA, macro, hash analysis
- **Threat Intelligence** – VirusTotal, PhishTank, AbuseIPDB integration
- **SOC Dashboard** – Real-time alerts, heatmaps, analytics
- **AI Security Assistant** – RAG-based chatbot

> ⚠️ **Legal Notice**: The phishing simulation component is designed ONLY for authorized security awareness training in controlled environments. Unauthorized use is strictly prohibited.

---

## Architecture

```
PhishShield-AI/
├── backend/          # FastAPI backend services
├── frontend/         # React + TypeScript dashboard
├── docker/           # Docker configurations
├── docs/             # Documentation & diagrams
├── tests/            # Unit & integration tests
├── scripts/          # Utility scripts
├── datasets/         # Sample training datasets
└── config/           # Configuration files
```

## Quick Start

### Prerequisites
- Docker & Docker Compose
- Python 3.11+
- Node.js 18+

### Installation

```bash
git clone https://github.com/youorg/PhishShield-AI.git
cd PhishShield-AI
cp config/.env.example config/.env
# Edit config/.env with your API keys
docker-compose up --build
```

Access:
- Frontend: http://localhost:3000
- API Docs: http://localhost:8000/docs
- Flower (Celery): http://localhost:5555

## Modules

| Module | Description |
|--------|-------------|
| Authentication | JWT, RBAC, MFA, Audit Logs |
| Campaign Manager | Phishing awareness simulations |
| Email Analyzer | AI-powered phishing detection |
| URL Detector | Multi-vector URL risk scoring |
| Website Detector | Visual clone & fake login detection |
| Attachment Scanner | YARA, macro, hash scanning |
| NLP Analyzer | Entity extraction, BEC detection |
| ML Engine | Ensemble classifiers + Transformers |
| Threat Intelligence | External feed enrichment |
| Dashboard | SOC real-time analytics |
| Reports | PDF/Excel/CSV generation |
| Notifications | Slack, Teams, Telegram, Email |
| AI Assistant | RAG-powered security chatbot |

## Tech Stack

- **Backend**: Python, FastAPI, Celery, Redis, PostgreSQL
- **Frontend**: React, TypeScript, Tailwind CSS, Chart.js
- **AI/ML**: Scikit-learn, XGBoost, Transformers, spaCy
- **Security**: YARA, VirusTotal API, PhishTank, AbuseIPDB
- **DevOps**: Docker, GitHub Actions, Nginx

## License

MIT License – See [LICENSE](LICENSE)

## Contributing

See [CONTRIBUTING.md](docs/CONTRIBUTING.md)
