#!/bin/sh
# Create .env from .env.example with freshly generated secrets.
set -eu
cd "$(dirname "$0")/.."
if [ -f .env ]; then
  echo ".env already exists - refusing to overwrite. Remove it first if you really mean to." >&2
  exit 1
fi
hex() { openssl rand -hex "$1"; }
sed \
  -e "s|^EMPRIT_DB_ADMIN_PASSWORD=.*|EMPRIT_DB_ADMIN_PASSWORD=$(hex 24)|" \
  -e "s|^EMPRIT_DB_OWNER_PASSWORD=.*|EMPRIT_DB_OWNER_PASSWORD=$(hex 24)|" \
  -e "s|^EMPRIT_DB_APP_PASSWORD=.*|EMPRIT_DB_APP_PASSWORD=$(hex 24)|" \
  -e "s|^EMPRIT_REDIS_PASSWORD=.*|EMPRIT_REDIS_PASSWORD=$(hex 24)|" \
  -e "s|^EMPRIT_SECRET_KEY=.*|EMPRIT_SECRET_KEY=$(hex 32)|" \
  -e "s|^EMPRIT_DATA_KEY=.*|EMPRIT_DATA_KEY=$(openssl rand -base64 32)|" \
  .env.example > .env
chmod 600 .env
echo "Wrote .env with new secrets. Store a copy of EMPRIT_DATA_KEY with your backups."
