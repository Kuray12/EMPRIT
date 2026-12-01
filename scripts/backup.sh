#!/bin/sh
# Consistent backup of the EMPRIT database (custom format) plus a copy of the encryption key.
# Usage: ./scripts/backup.sh [output-dir]   (default: ./backups)
set -eu
cd "$(dirname "$0")/.."
OUT="${1:-backups}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
umask 077
docker compose exec -T postgres pg_dump -U emprit_admin -d emprit -Fc --no-owner > "$OUT/emprit-$STAMP.dump"
# MFA secrets in the dump are only usable with EMPRIT_DATA_KEY; keep the two together but secured.
grep -E '^(EMPRIT_DATA_KEY|EMPRIT_SECRET_KEY)=' .env > "$OUT/emprit-$STAMP.keys"
sha256sum "$OUT/emprit-$STAMP.dump" "$OUT/emprit-$STAMP.keys" > "$OUT/emprit-$STAMP.sha256"
echo "Backup written to $OUT/emprit-$STAMP.{dump,keys,sha256}"
echo "Store the .keys file separately from the .dump (e.g. a secrets vault)."
