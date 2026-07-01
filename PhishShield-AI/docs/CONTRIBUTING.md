# Contributing to PhishShield AI

Thank you for your interest in contributing! This document outlines the process.

## ⚠️ Important Notice

Contributions that add functionality for **unauthorized phishing attacks**, spam distribution, or any form of malicious activity will be **immediately rejected**. All contributions must serve defensive cybersecurity and authorized awareness training only.

## Getting Started

1. **Fork** the repository
2. **Clone** your fork: `git clone https://github.com/yourname/PhishShield-AI.git`
3. **Create a branch**: `git checkout -b feature/your-feature-name`
4. **Follow** the development setup in [INSTALLATION.md](INSTALLATION.md)

## Development Workflow

### Code Style

**Python** – Follow PEP 8 with 120-char line limit:
```bash
pip install flake8 black isort
black backend/ config/
isort backend/ config/
flake8 backend/ config/ --max-line-length=120
```

**TypeScript** – ESLint + Prettier:
```bash
cd frontend
npm run lint
npx prettier --write src/
```

### Running Tests

```bash
# All backend tests
pytest tests/ -v --asyncio-mode=auto

# Single test file
pytest tests/test_url_analyzer.py -v

# With coverage (must be ≥ 80%)
pytest tests/ --cov=backend --cov-report=term-missing
```

### Commit Messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
feat(email-analyzer): add DKIM signature validation
fix(url-analyzer): handle unicode domains in typosquat check
test(campaigns): add integration test for launch endpoint
docs(api): update authentication section
chore(deps): bump xgboost to 2.0.3
```

### Pull Request Process

1. Ensure all tests pass and coverage doesn't decrease
2. Add/update tests for new functionality
3. Update relevant documentation
4. Write a clear PR description with:
   - What changed and why
   - How it was tested
   - Any breaking changes
5. Request a review from maintainers

### Branch Naming

```
feature/  – New features
fix/      – Bug fixes
docs/     – Documentation only
refactor/ – Code restructuring
test/     – Test additions/updates
chore/    – Maintenance
```

## Security Vulnerability Reporting

**Do NOT open a public issue for security vulnerabilities.**

Email security@phishshield.ai with:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

We aim to respond within 48 hours and will credit researchers in the changelog.

## Code of Conduct

- Be respectful and professional
- Focus on constructive feedback
- Assume good intent from other contributors
- Keep discussions on-topic

## License

By contributing, you agree that your contributions will be licensed under the project's MIT License.
