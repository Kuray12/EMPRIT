#!/bin/sh
# Generate a self-signed certificate on first start if none is mounted. Replace tls.crt/tls.key
# in the "certs" volume with a certificate from your CA for production use.
set -eu
CERT_DIR=/etc/nginx/certs
if [ ! -s "$CERT_DIR/tls.crt" ] || [ ! -s "$CERT_DIR/tls.key" ]; then
  CN="${EMPRIT_TLS_CN:-localhost}"
  echo "emprit: generating self-signed certificate for CN=$CN"
  mkdir -p "$CERT_DIR"
  openssl req -x509 -newkey rsa:3072 -sha256 -days 397 -nodes \
    -keyout "$CERT_DIR/tls.key" -out "$CERT_DIR/tls.crt" \
    -subj "/CN=$CN/O=EMPRIT self-signed" \
    -addext "subjectAltName=DNS:$CN,DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
  chmod 600 "$CERT_DIR/tls.key"
fi
