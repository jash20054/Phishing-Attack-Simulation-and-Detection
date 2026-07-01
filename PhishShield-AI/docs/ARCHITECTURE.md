# PhishShield AI – Architecture Overview

## System Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                          PhishShield AI Platform                        │
├──────────────┬──────────────────────────────────┬───────────────────────┤
│   Frontend   │           Backend                 │   External Services   │
│  (React/TS)  │         (FastAPI)                 │                       │
├──────────────┼──────────────────────────────────┼───────────────────────┤
│ Dashboard    │  /api/v1/auth        ─JWT/RBAC   │  VirusTotal API       │
│ Campaigns    │  /api/v1/campaigns   ─CRUD        │  PhishTank            │
│ Email Scan   │  /api/v1/analyze/    ─AI+ML       │  AbuseIPDB            │
│ URL Scan     │  /api/v1/threat-intel─Enrichment  │  AlienVault OTX       │
│ File Scan    │  /api/v1/dashboard   ─Metrics     │  Google Safe Browse   │
│ Threat Intel │  /api/v1/reports     ─PDF/Excel   │  OpenAI GPT           │
│ AI Assistant │  /api/v1/assistant   ─RAG Chat    │  SMTP/Slack/Teams     │
│ Reports      │  /api/v1/track/      ─Campaign    │                       │
└──────────────┴──────────────────────────────────┴───────────────────────┘
       │                     │                              │
       │              ┌──────┴──────┐                      │
       │              │  Task Queue │                      │
       │              │  (Celery/   │                      │
       │              │   Redis)    │                      │
       │              └──────┬──────┘                      │
       │                     │                              │
       └─────────────────────┼──────────────────────────────┘
                             │
                    ┌────────┴────────┐
                    │   PostgreSQL    │
                    │   Database      │
                    └─────────────────┘
```

## Component Layers

### 1. Presentation Layer (React + TypeScript)
- **Framework**: React 18 with TypeScript
- **Routing**: React Router v6
- **State**: Zustand (auth), React Query (server state)
- **Styling**: Tailwind CSS
- **Charts**: Chart.js + react-chartjs-2
- **Build**: Vite

### 2. API Gateway (Nginx)
- TLS termination
- Rate limiting (60 req/min per IP)
- Load balancing
- Security headers
- Reverse proxy to FastAPI and React

### 3. Application Layer (FastAPI)
- Async Python 3.11 with uvloop
- JWT authentication + RBAC
- Rate limiting middleware
- Audit logging middleware
- Security headers middleware

#### API Modules
| Module | Path | Functionality |
|--------|------|---------------|
| Auth | `/api/v1/auth` | JWT login, MFA, password |
| Users | `/api/v1/users` | CRUD, roles, audit logs |
| Campaigns | `/api/v1/campaigns` | Simulation management |
| Email Analysis | `/api/v1/analyze/email` | Phishing detection |
| URL Analysis | `/api/v1/analyze/url` | Risk scoring |
| Attachment | `/api/v1/analyze/attachment` | YARA + hash scan |
| Website | `/api/v1/analyze/website` | Clone detection |
| Threat Intel | `/api/v1/threat-intel` | External feed lookups |
| Dashboard | `/api/v1/dashboard` | SOC metrics |
| Reports | `/api/v1/reports` | PDF/Excel export |
| Notifications | `/api/v1/notifications` | Alert dispatch |
| AI Assistant | `/api/v1/assistant` | RAG chatbot |
| Tracking | `/api/v1/track` | Campaign pixel/click |

### 4. AI/ML Layer
- **URL Classifier**: Random Forest + XGBoost ensemble (20 features)
- **Email Classifier**: Gradient Boost + Random Forest (14 features)
- **NLP**: spaCy NER + regex-based IoC extraction
- **BEC Detection**: Pattern matching + zero-shot classification
- **AI Assistant**: OpenAI GPT-4o-mini with RAG fallback

### 5. Data Layer
- **Primary DB**: PostgreSQL 15 (async via SQLAlchemy + asyncpg)
- **Cache/Queue**: Redis 7 (Celery broker + result backend)
- **ORM**: SQLAlchemy 2.0 with async sessions
- **Migrations**: Alembic

### 6. Background Processing (Celery)
| Task | Schedule | Description |
|------|----------|-------------|
| `send_campaign_emails` | On demand | Dispatches simulation emails |
| `scan_url_async` | On demand | Background URL scanning |
| `cleanup_old_scans` | Daily 2AM | Removes scans >90 days |
| `refresh_threat_feeds` | Hourly | Refreshes external feed cache |
| `schedule_daily_summary` | Daily 8AM | Sends summary notifications |
| `generate_campaign_report` | On demand | Background report generation |

## Security Architecture

```
Request → Nginx (TLS) → Rate Limiter → Security Headers
        → CORS Check → JWT Validation → RBAC Check
        → Input Validation → Business Logic → Audit Log → Response
```

### Security Controls
| Control | Implementation |
|---------|----------------|
| Authentication | JWT HS256, 30-min access, 7-day refresh |
| MFA | TOTP (RFC 6238) via pyotp |
| Authorization | Role-Based (admin, trainer, soc_analyst, employee) |
| Rate Limiting | Sliding window: 60/min, 1000/hr per IP |
| Input Validation | Pydantic v2 schema validation |
| SQL Injection | SQLAlchemy parameterized queries |
| XSS Prevention | Pydantic escaping + CSP headers |
| CSRF | SameSite cookies + CORS policy |
| Secrets | Environment variables, never in code |
| Audit Trail | Immutable AuditLog table for all actions |
| File Upload | MIME type validation, size limits, sandboxed scanning |

## Data Flow – Email Analysis

```
User uploads .eml
      ↓
Parse headers (SPF/DKIM/DMARC)
      ↓
Extract body text + HTML
      ↓
NLP Analysis (spaCy)
    ├── Entity extraction
    ├── Urgency scoring
    └── BEC pattern detection
      ↓
ML Feature Extraction (14 features)
      ↓
Ensemble Classifier (RF + GB)
      ↓
Threat Intel Enrichment
    ├── URL scanning
    └── Domain reputation
      ↓
Risk Score Aggregation
      ↓
Store EmailScanResult
      ↓
Return Response + Recommendations
```

## Database Schema (ERD Summary)

```
users ──────────── roles
  │                  
  ├── campaigns ──── campaign_targets ──── campaign_events
  ├── audit_logs
  ├── email_scan_results
  ├── url_scan_results
  ├── attachment_scans
  ├── threat_reports
  └── notification_logs
```

## Deployment Architecture

```
Internet → Cloudflare/CDN → Nginx Load Balancer
                                    │
                    ┌───────────────┴──────────────────┐
                    │                                  │
              FastAPI (4 workers)              React (Nginx)
                    │
          ┌─────────┴──────────┐
          │                    │
    PostgreSQL              Redis
    (Primary + Replica)   (Sentinel/Cluster)
          │
    Celery Workers (4)
    Celery Beat (1)
```
