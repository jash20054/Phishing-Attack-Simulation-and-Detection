#!/usr/bin/env python3
"""
PhishShield AI – Health Check Script
Verifies all services are running correctly.

Usage:
    python scripts/health_check.py
    python scripts/health_check.py --host https://your-domain.com
"""
import argparse
import sys
import urllib.request
import urllib.error
import json


def check(url: str, name: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = json.loads(resp.read())
            status = data.get("status", "unknown")
            print(f"  ✅ {name}: {status}")
            return True
    except urllib.error.HTTPError as e:
        print(f"  ❌ {name}: HTTP {e.code}")
    except Exception as e:
        print(f"  ❌ {name}: {e}")
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="http://localhost:8000")
    args = parser.parse_args()

    print(f"\nPhishShield AI Health Check — {args.host}\n")
    base = args.host.rstrip("/")

    results = [
        check(f"{base}/api/v1/health", "API Liveness"),
        check(f"{base}/api/v1/health/ready", "API Readiness"),
    ]

    print()
    if all(results):
        print("✅ All checks passed")
        sys.exit(0)
    else:
        failed = results.count(False)
        print(f"❌ {failed}/{len(results)} check(s) failed")
        sys.exit(1)


if __name__ == "__main__":
    main()
