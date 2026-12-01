#!/bin/sh
# Backup/restore drill: restore a backup into a throw-away PostgreSQL (same image, no published ports,
# own network) and verify it against the live database. Production is only read, never changed.
# Usage: ./scripts/restore-drill.sh [backups/emprit-<UTC>.dump]   (default: newest backup)
set -eu
cd "$(dirname "$0")/.."
DUMP="${1:-$(ls -1t backups/*.dump 2>/dev/null | head -1)}"
[ -n "$DUMP" ] && [ -f "$DUMP" ] || { echo "no backup found (run scripts/backup.sh first)" >&2; exit 1; }
SUM="${DUMP%.dump}.sha256"
echo "== Drill for $DUMP"
if [ -f "$SUM" ]; then sha256sum -c "$SUM" | sed 's/^/   /'; else echo "   (no checksum file)"; fi

PG_IMAGE="$(docker compose config --images | grep '^postgres:' | head -1)"
NAME="emprit-restore-drill-$$"
NET="$NAME-net"
PW="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM

docker network create --internal "$NET" >/dev/null
docker run -d --name "$NAME" --network "$NET" \
  -e POSTGRES_USER=emprit_admin -e POSTGRES_PASSWORD="$PW" -e POSTGRES_DB=postgres \
  -e EMPRIT_DB_OWNER_PASSWORD="$PW" -e EMPRIT_DB_APP_PASSWORD="$PW" \
  -v "$(pwd)/deploy/postgres/init:/docker-entrypoint-initdb.d:ro" "$PG_IMAGE" >/dev/null
printf "   waiting for the drill database"
i=0; until docker exec "$NAME" pg_isready -h 127.0.0.1 -U emprit_admin -d emprit >/dev/null 2>&1; do i=$((i+1)); [ $i -gt 60 ] && { echo " timeout"; exit 1; }; printf "."; sleep 2; done; echo

START=$(date +%s)
docker exec -i "$NAME" pg_restore -U emprit_admin -d emprit --no-owner --role=emprit_owner --exit-on-error < "$DUMP"
echo "== Restored in $(( $(date +%s) - START )) s"

Q_COUNTS="SELECT string_agg(t || '=' || n, ' ' ORDER BY t) FROM (
  SELECT 'tenants' t, count(*) n FROM tenants UNION ALL SELECT 'users', count(*) FROM users
  UNION ALL SELECT 'assets', count(*) FROM assets UNION ALL SELECT 'findings', count(*) FROM findings
  UNION ALL SELECT 'evidence', count(*) FROM evidence UNION ALL SELECT 'validations', count(*) FROM validations
  UNION ALL SELECT 'reports', count(*) FROM reports UNION ALL SELECT 'rating_snapshots', count(*) FROM rating_snapshots
  UNION ALL SELECT 'cves', count(*) FROM cves) x"
restored=$(docker exec "$NAME" psql -U emprit_admin -d emprit -tAc "$Q_COUNTS")
head_r=$(docker exec "$NAME" psql -U emprit_admin -d emprit -tAc "SELECT version_num FROM alembic_version")
chain=$(docker exec "$NAME" psql -U emprit_admin -d emprit -tAc "SELECT checked || ' events, first invalid: ' || coalesce(first_invalid_id::text, 'none') FROM audit_verify_chain()")
rls=$(docker exec "$NAME" psql -U emprit_admin -d emprit -tAc "SELECT count(*) FILTER (WHERE relrowsecurity) || '/' || count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND relkind = 'r' AND EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = c.relname AND column_name = 'tenant_id')")
app_rls=$(docker exec -e PGPASSWORD="$PW" "$NAME" psql -h 127.0.0.1 -U emprit_app -d emprit -tAc "SELECT count(*) FROM findings")
live=$(docker compose exec -T postgres psql -U emprit_admin -d emprit -tAc "$Q_COUNTS")
head_l=$(docker compose exec -T postgres psql -U emprit_admin -d emprit -tAc "SELECT version_num FROM alembic_version")

echo "== Results"
echo "   schema head      restored=$head_r live=$head_l"
echo "   audit chain      $chain"
echo "   RLS on tenant tables (restored): $rls"
echo "   runtime role without tenant context sees $app_rls findings (expected 0: RLS active after restore)"
echo "   restored rows    $restored"
echo "   live rows        $live"
status=0
[ "$head_r" = "$head_l" ] || { echo "FAIL: schema head differs"; status=1; }
case "$chain" in *"first invalid: none") ;; *) echo "FAIL: audit chain broken"; status=1 ;; esac
[ "$app_rls" = "0" ] || { echo "FAIL: RLS not effective for the runtime role"; status=1; }
[ "$status" = 0 ] && echo "== DRILL PASSED (row counts may legitimately differ by activity since the backup)" || echo "== DRILL FAILED"
exit $status
