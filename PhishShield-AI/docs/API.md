# PhishShield AI – API Reference

Base URL: `https://your-domain.com/api/v1`

All endpoints (except tracking) require `Authorization: Bearer <token>` header.

Interactive docs: `http://localhost:8000/docs` (development mode)

---

## Authentication

### POST /auth/login
Login with username/password.

**Request** (form-data):
```
username=admin@phishshield.ai
password=AdminPass123!
```

**Response 200**:
```json
{
  "access_token": "eyJ...",
  "refresh_token": "eyJ...",
  "token_type": "bearer",
  "expires_in": 1800
}
```

### POST /auth/register
Register a new user account.

**Request**:
```json
{
  "email": "user@company.com",
  "username": "jsmith",
  "password": "SecurePass123!",
  "full_name": "John Smith"
}
```

### POST /auth/refresh
Refresh access token using refresh token.

### POST /auth/mfa/setup
Set up TOTP multi-factor authentication. Returns provisioning URI and QR data.

### POST /auth/mfa/verify
Verify a TOTP code to enable MFA.

### POST /auth/change-password
Change authenticated user's password.

### POST /auth/logout
Log out (client should discard tokens).

---

## Email Analysis

### POST /analyze/email
Analyze email content for phishing indicators.

**Request**:
```json
{
  "subject": "URGENT: Account suspended",
  "sender": "security@paypal-fake.tk",
  "recipient": "victim@company.com",
  "body_text": "Click here to verify: http://evil.tk/verify",
  "headers": {}
}
```

**Response**:
```json
{
  "scan_id": "uuid",
  "risk_score": 0.7825,
  "verdict": "phishing",
  "is_phishing": true,
  "is_bec": false,
  "spf_pass": false,
  "dkim_pass": false,
  "dmarc_pass": false,
  "has_suspicious_links": true,
  "urgency_score": 0.45,
  "impersonation_target": "paypal",
  "entities": {"urls": [...], "emails": [...]},
  "recommendations": ["SPF check failed", "Brand impersonation detected"]
}
```

### POST /analyze/email/upload
Upload a `.eml` file (multipart/form-data).

---

## URL Analysis

### POST /analyze/url
Analyze a URL for phishing/malware risk.

**Request**:
```json
{
  "url": "http://paypal-secure.tk/login",
  "follow_redirects": true,
  "check_virustotal": true
}
```

**Response**:
```json
{
  "scan_id": "uuid",
  "url": "http://paypal-secure.tk/login",
  "domain": "paypal-secure.tk",
  "risk_score": 0.85,
  "verdict": "malicious",
  "is_phishing": true,
  "is_typosquat": false,
  "is_homograph": false,
  "has_redirect": false,
  "ssl_valid": false,
  "virustotal_positives": 12,
  "recommendations": ["Invalid SSL certificate", "Suspicious TLD .tk"]
}
```

### POST /analyze/url/bulk
Analyze up to 50 URLs at once.

**Request**:
```json
{
  "urls": ["http://evil.tk/1", "http://evil.xyz/2"],
  "follow_redirects": false
}
```

---

## Attachment Analysis

### POST /analyze/attachment
Upload a file for malware scanning (multipart/form-data).

**Supported types**: `.pdf`, `.docx`, `.xlsx`, `.zip`, `.rar`, `.js`, `.exe`

**Response**:
```json
{
  "scan_id": "uuid",
  "filename": "invoice.docx",
  "sha256": "abc123...",
  "risk_score": 0.65,
  "is_malicious": true,
  "has_macros": true,
  "has_obfuscation": false,
  "yara_matches": ["PhishingDocument_MacroAutoOpen"],
  "virustotal_positives": 3,
  "extracted_urls": ["http://evil.tk/download"],
  "recommendations": ["Macros detected", "YARA rules matched"]
}
```

---

## Website Analysis

### POST /analyze/website/url
Analyze a website URL for brand impersonation and fake login pages.

**Request**:
```json
{"url": "http://paypal-secure.tk/login"}
```

### POST /analyze/website/html
Analyze provided HTML source.

**Request**:
```json
{
  "html": "<html>...</html>",
  "source_url": "http://suspicious.tk"
}
```

---

## Threat Intelligence

### GET /threat-intel/lookup/url?url={url}
Look up a URL in VirusTotal, PhishTank, and other feeds.

### GET /threat-intel/lookup/domain?domain={domain}
Look up a domain.

### GET /threat-intel/lookup/ip?ip={ip}
Look up an IP address (includes AbuseIPDB score).

### GET /threat-intel/lookup/hash?hash_value={hash}
Look up a file hash (MD5/SHA1/SHA256).

**Response**:
```json
{
  "indicator": "example.com",
  "indicator_type": "domain",
  "risk_score": 0.0,
  "verdict": "benign",
  "sources": {"virustotal": {"malicious": 0, "total": 84}},
  "tags": []
}
```

---

## Campaigns

### POST /campaigns
Create a phishing awareness campaign.

### GET /campaigns
List all campaigns.

### GET /campaigns/{id}
Get campaign details.

### POST /campaigns/{id}/targets
Add target employees to a campaign.

**Request**:
```json
[
  {"email": "alice@company.com", "first_name": "Alice", "department": "Finance"},
  {"email": "bob@company.com", "first_name": "Bob", "department": "IT"}
]
```

### POST /campaigns/{id}/launch
Launch a draft campaign (sends simulation emails).

### GET /campaigns/{id}/stats
Get campaign engagement statistics.

**Response**:
```json
{
  "total_targets": 50,
  "emails_sent": 50,
  "emails_opened": 18,
  "links_clicked": 7,
  "credentials_submitted": 2,
  "reported_phishing": 12,
  "open_rate": 36.0,
  "click_rate": 14.0,
  "report_rate": 24.0
}
```

---

## Reports

### GET /reports/campaign/{id}/pdf
Download campaign report as PDF.

### GET /reports/campaign/{id}/excel
Download campaign results as Excel.

### GET /reports/campaign/{id}/csv
Download target list as CSV.

### GET /reports/threat-summary/pdf?days={n}
Download threat intelligence summary as PDF.

---

## Dashboard

### GET /dashboard/overview?days={n}
SOC overview metrics (email/URL/attachment stats, campaigns).

### GET /dashboard/trends?days={n}
Daily detection trend data for charts.

### GET /dashboard/campaign-heatmap
Click/open counts by hour and day of week.

### GET /dashboard/risk-distribution
Risk score distribution histogram.

---

## AI Assistant

### POST /assistant/chat
Chat with the AI security assistant.

**Request**:
```json
{
  "message": "Why is this email considered phishing?",
  "history": [
    {"role": "user", "content": "..."},
    {"role": "assistant", "content": "..."}
  ],
  "context_type": "email",
  "context_id": "scan-uuid"
}
```

**Response**:
```json
{
  "reply": "This email exhibits several phishing indicators...",
  "sources": ["OpenAI GPT-4o-mini", "PhishShield Knowledge Base"],
  "confidence": 0.85,
  "follow_up_questions": ["What is DMARC?", "How can I verify the sender?"]
}
```

### GET /assistant/suggestions?topic={topic}
Get security awareness tips (topics: email, url, attachment, general).

---

## Notifications

### POST /notifications/test
Send a test notification to a channel.

**Request**:
```json
{
  "channel": "slack",
  "message": "Test alert from PhishShield AI"
}
```

### GET /notifications/channels/status
Check which channels are configured.

### POST /notifications/alert
Broadcast a security alert to all channels.

---

## Campaign Tracking (No Auth Required)

These endpoints are called by email clients and browsers during simulations.

### GET /track/open/{token}
Email open tracking pixel (returns 1x1 GIF).

### GET /track/click/{token}
Link click tracker (redirects to awareness page).

### POST /track/submit/{token}
Credential submission marker (no credentials stored).

### POST /track/report/{token}
Phishing report by employee (positive action).

---

## HTTP Status Codes

| Code | Meaning |
|------|---------|
| 200 | Success |
| 201 | Created |
| 204 | No Content (delete) |
| 400 | Bad Request |
| 401 | Unauthorized (missing/invalid token) |
| 403 | Forbidden (insufficient role) |
| 404 | Not Found |
| 409 | Conflict (duplicate) |
| 413 | Payload Too Large |
| 422 | Unprocessable Entity (validation error) |
| 429 | Too Many Requests (rate limited) |
| 500 | Internal Server Error |
