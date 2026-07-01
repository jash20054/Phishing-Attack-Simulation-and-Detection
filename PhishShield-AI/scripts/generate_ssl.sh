#!/bin/bash
# PhishShield AI – Generate Self-Signed SSL Certificates for development
# Usage: bash scripts/generate_ssl.sh

set -e

SSL_DIR="docker/nginx/ssl"
mkdir -p "$SSL_DIR"

echo "Generating self-signed SSL certificate for development..."

openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout "$SSL_DIR/key.pem" \
  -out "$SSL_DIR/cert.pem" \
  -subj "/C=US/ST=CA/L=SanFrancisco/O=PhishShield/OU=Security/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

echo "✅ SSL certificates generated:"
echo "   Certificate: $SSL_DIR/cert.pem"
echo "   Private key: $SSL_DIR/key.pem"
echo ""
echo "⚠️  These are self-signed certificates for development only."
echo "   Use proper CA-signed certificates in production."
