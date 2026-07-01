#!/usr/bin/env python3
"""
PhishShield AI – ML Model Training Script
Trains URL and email phishing classifiers from CSV datasets.

Usage:
    python scripts/train_models.py
    python scripts/train_models.py --dataset-dir datasets --model-dir backend/machine_learning/models
"""
import argparse
import csv
import logging
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger(__name__)


def load_url_dataset(csv_path: str):
    """Load URLs and labels from CSV."""
    from backend.machine_learning.feature_extractor import URLFeatureExtractor
    ext = URLFeatureExtractor()
    X, y = [], []
    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                features = ext.to_vector(row["url"])
                label = int(row["label"])
                X.append(features)
                y.append(label)
            except Exception as e:
                logger.debug("Skipping row: %s", e)
    logger.info("Loaded %d URL samples", len(X))
    return np.array(X), np.array(y)


def load_email_dataset(csv_path: str):
    """Load emails and labels from CSV."""
    from backend.machine_learning.feature_extractor import EmailFeatureExtractor
    ext = EmailFeatureExtractor()
    X, y = [], []
    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                email_data = {
                    "subject": row.get("subject", ""),
                    "sender": row.get("sender", ""),
                    "body_text": row.get("body", ""),
                }
                features = ext.to_vector(email_data)
                label = int(row["label"])
                X.append(features)
                y.append(label)
            except Exception as e:
                logger.debug("Skipping row: %s", e)
    logger.info("Loaded %d email samples", len(X))
    return np.array(X), np.array(y)


def train_url_model(dataset_dir: str):
    """Train the URL phishing classifier."""
    csv_path = os.path.join(dataset_dir, "phishing_urls.csv")
    if not os.path.exists(csv_path):
        logger.warning("URL dataset not found: %s — skipping", csv_path)
        return

    X, y = load_url_dataset(csv_path)
    if len(X) < 10:
        logger.warning("Not enough URL samples (%d) to train a reliable model", len(X))
        return

    from backend.machine_learning.model_trainer import PhishingModelTrainer
    trainer = PhishingModelTrainer()
    result = trainer.train_url_classifier(X, y)

    if "error" in result:
        logger.error("URL model training failed: %s", result["error"])
    else:
        logger.info(
            "✅ URL model trained | F1: %.4f ± %.4f | Samples: %d",
            result["cv_f1_mean"],
            result["cv_f1_std"],
            result["n_samples"],
        )


def train_email_model(dataset_dir: str):
    """Train the email phishing classifier."""
    csv_path = os.path.join(dataset_dir, "phishing_emails.csv")
    if not os.path.exists(csv_path):
        logger.warning("Email dataset not found: %s — skipping", csv_path)
        return

    X, y = load_email_dataset(csv_path)
    if len(X) < 10:
        logger.warning("Not enough email samples (%d) to train a reliable model", len(X))
        return

    from backend.machine_learning.model_trainer import PhishingModelTrainer
    trainer = PhishingModelTrainer()
    result = trainer.train_email_classifier(X, y)

    if "error" in result:
        logger.error("Email model training failed: %s", result["error"])
    else:
        logger.info(
            "✅ Email model trained | F1: %.4f ± %.4f | Samples: %d",
            result["cv_f1_mean"],
            result["cv_f1_std"],
            result["n_samples"],
        )


def main():
    parser = argparse.ArgumentParser(description="PhishShield AI – Model Training")
    parser.add_argument("--dataset-dir", default="datasets", help="Path to datasets directory")
    parser.add_argument("--model-dir", default="backend/machine_learning/models")
    parser.add_argument("--model", choices=["url", "email", "all"], default="all")
    args = parser.parse_args()

    os.makedirs(args.model_dir, exist_ok=True)
    logger.info("Training models from: %s", os.path.abspath(args.dataset_dir))
    logger.info("Model output dir:     %s", os.path.abspath(args.model_dir))

    if args.model in ("url", "all"):
        logger.info("--- Training URL classifier ---")
        train_url_model(args.dataset_dir)

    if args.model in ("email", "all"):
        logger.info("--- Training Email classifier ---")
        train_email_model(args.dataset_dir)

    logger.info("🎉 Training complete!")


if __name__ == "__main__":
    main()
