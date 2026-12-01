#!/bin/sh
# Restore a backup produced by scripts/backup.sh into this installation.
# Usage: ./scripts/restore.sh backups/emprit-YYYYmmddTHHMMSSZ.dump
# The .env of this installation must hold the same EMPRIT_DATA_KEY / EMPRIT_SECRET_KEY as the
# backup's .keys file, otherwise enrolled authenticators and sessions will not work.
set -eu
cd "$(dirname "$0")/.."
DUMP="$1"
[ -f "$DUMP" ] || { echo "dump not found: $DUMP" >&2; exit 1; }
sum="${DUMP%.dump}.sha256"
[ -f "$sum" ] && sha256sum -c "$sum"
printf "This REPLACES the current EMPRIT database. Type RESTORE to continue: "
read -r answer
[ "$answer" = "RESTORE" ] || { echo "aborted"; exit 1; }
docker compose stop api worker web
docker compose exec -T postgres psql -U emprit_admin -d postgres -v ON_ERROR_STOP=1 \
  -c "DROP DATABASE IF EXISTS emprit WITH (FORCE);" -c "CREATE DATABASE emprit OWNER emprit_owner;" \
  -c "REVOKE ALL ON DATABASE emprit FROM PUBLIC;" -c "GRANT CONNECT ON DATABASE emprit TO emprit_app;"
docker compose exec -T postgres pg_restore -U emprit_admin -d emprit --no-owner --role=emprit_owner --exit-on-error < "$DUMP"
docker compose up -d
echo "Restore complete. Run: docker compose exec api python -m app.cli verify-audit"
