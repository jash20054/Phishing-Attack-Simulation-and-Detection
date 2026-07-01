# PhishShield AI – Sample Datasets

This directory contains sample datasets for training and testing ML models.

## Files

| File | Description | Format |
|------|-------------|--------|
| `phishing_urls.csv` | Labeled URL dataset for training | CSV |
| `phishing_emails.csv` | Labeled email dataset | CSV |
| `benign_urls.csv` | Known-clean URL examples | CSV |
| `email_samples.csv` | Mixed phishing/benign emails | CSV |

## Column Schemas

### phishing_urls.csv
| Column | Type | Description |
|--------|------|-------------|
| url | string | Full URL |
| label | int | 1=phishing, 0=benign |
| source | string | Dataset origin |

### phishing_emails.csv
| Column | Type | Description |
|--------|------|-------------|
| subject | string | Email subject |
| sender | string | Sender address |
| body | string | Email body text |
| label | int | 1=phishing, 0=benign |
| source | string | Dataset origin |

## Public Datasets Used for Training

- [UCI Phishing URLs Dataset](https://archive.ics.uci.edu/ml/datasets/phishing+websites)
- [Enron Email Dataset](https://www.cs.cmu.edu/~enron/)
- [SpamAssassin Public Corpus](https://spamassassin.apache.org/old/publiccorpus/)
- [Nazario Phishing Corpus](https://monkey.org/~jose/phishing/)
- [PhishTank](https://phishtank.org/)
- [OpenPhish](https://openphish.com/)

## Usage

```bash
# Train models using sample datasets
python scripts/train_models.py

# Seed database with test data
python scripts/seed_db.py
```

> Note: The sample CSVs in this directory are for development/testing only.
> Replace with full public datasets for production-quality models.
