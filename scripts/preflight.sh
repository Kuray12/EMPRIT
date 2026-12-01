#!/bin/sh
# Production preflight: checks configuration and the running installation before go-live.
# Usage: ./scripts/preflight.sh            exit code 1 when any FAIL is found
set -u
cd "$(dirname "$0")/.."
FAIL=0; WARN=0
pass() { printf "  PASS  %s\n" "$1"; }
warn() { printf "  WARN  %s\n" "$1"; WARN=$((WARN+1)); }
fail() { printf "  FAIL  %s\n" "$1"; FAIL=$((FAIL+1)); }
env_get() { grep -E "^$1=" .env 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '"' ; }

echo "== Configuration (.env)"
[ -f .env ] || { fail ".env missing (run scripts/generate-env.sh)"; exit 1; }
[ "$(stat -c %a .env 2>/dev/null || echo 600)" -le 640 ] 2>/dev/null && pass ".env is not world-readable" || warn ".env permissions are broad (chmod 600 .env)"
[ "$(env_get EMPRIT_ENV)" = "production" ] || [ -z "$(env_get EMPRIT_ENV)" ] && pass "EMPRIT_ENV=production" || fail "EMPRIT_ENV is '$(env_get EMPRIT_ENV)' (must be production)"
[ "$(env_get EMPRIT_DEV_SKIP_MFA)" = "true" ] && fail "EMPRIT_DEV_SKIP_MFA=true: MFA is bypassed" || pass "MFA enforced"
[ "$(env_get EMPRIT_SCAN_ALLOW_PRIVATE)" = "true" ] && fail "EMPRIT_SCAN_ALLOW_PRIVATE=true: scanner may reach private networks" || pass "scanner restricted to public addresses"
[ "$(env_get EMPRIT_EXPOSE_API_DOCS)" = "true" ] && warn "interactive API docs are exposed" || pass "API docs not exposed"
for k in EMPRIT_SECRET_KEY EMPRIT_DB_ADMIN_PASSWORD EMPRIT_DB_OWNER_PASSWORD EMPRIT_DB_APP_PASSWORD EMPRIT_REDIS_PASSWORD; do
  v="$(env_get $k)"; [ "${#v}" -ge 32 ] && pass "$k is long (${#v} chars)" || fail "$k is shorter than 32 characters"
done
dk="$(env_get EMPRIT_DATA_KEY)"; [ "$(printf %s "$dk" | base64 -d 2>/dev/null | wc -c)" -eq 32 ] && pass "EMPRIT_DATA_KEY is 32 bytes" || fail "EMPRIT_DATA_KEY is not base64 of 32 bytes"
url="$(env_get EMPRIT_PUBLIC_URL)"
case "$url" in https://localhost*|https://127.*|"") warn "EMPRIT_PUBLIC_URL is '$url' (set the real hostname for links in emails)";; https://*) pass "public URL $url";; *) fail "EMPRIT_PUBLIC_URL must use https";; esac
[ -n "$(env_get EMPRIT_SMTP_HOST)" ] && pass "SMTP configured" || warn "SMTP not configured: invitations, reports and notifications are not emailed"

echo "== Running installation"
unhealthy="$(docker compose ps --format '{{.Service}} {{.Status}}' | grep -vE 'healthy|Exit 0|scan-target' | grep -v '^migrate' || true)"
[ -z "$unhealthy" ] && pass "all services healthy" || fail "not healthy: $unhealthy"
docker compose ps --format '{{.Service}}' | grep -q scan-target && fail "test target container is running (docker compose stop scan-target)" || pass "no test containers running"
PORT="$(env_get EMPRIT_HTTPS_PORT)"; PORT="${PORT:-8443}"
hdr="$(curl -sk -D - -o /dev/null "https://localhost:$PORT/" 2>/dev/null)"
for h in Strict-Transport-Security Content-Security-Policy X-Content-Type-Options X-Frame-Options Referrer-Policy; do
  printf %s "$hdr" | grep -qi "^$h:" && pass "header $h" || fail "header $h missing"
done
printf %s "$hdr" | grep -qi "^server: nginx/" && fail "server version disclosed" || pass "server version hidden"
curl -sk "https://localhost:$PORT/api/health" | grep -q version && fail "API version disclosed publicly" || pass "API version not disclosed"
[ "$(curl -sk -o /dev/null -w %{http_code} "https://localhost:$PORT/api/health/ready")" = "404" ] && pass "readiness endpoint not public" || fail "readiness endpoint public"
if command -v openssl >/dev/null 2>&1; then
  for v in tls1 tls1_1; do
    echo | openssl s_client -connect "localhost:$PORT" -$v >/dev/null 2>&1 && fail "$v accepted" || pass "$v refused"
  done
  issuer="$(echo | openssl s_client -connect "localhost:$PORT" 2>/dev/null | openssl x509 -noout -issuer -subject 2>/dev/null)"
  subj="$(printf %s "$issuer" | grep subject | sed 's/subject=//')"; iss="$(printf %s "$issuer" | grep issuer | sed 's/issuer=//')"
  [ -n "$iss" ] && [ "$iss" = "$subj" ] && warn "TLS certificate is self-signed (mount a trusted certificate as certs/tls.crt + tls.key)" || pass "TLS certificate issued by a CA"
else
  warn "openssl not available: TLS protocol checks skipped"
fi
chain="$(docker compose exec -T postgres psql -U emprit_admin -d emprit -tAc "SELECT coalesce(first_invalid_id::text,'ok') FROM audit_verify_chain()" 2>/dev/null)"
[ "$chain" = "ok" ] && pass "audit hash chain intact" || fail "audit hash chain: $chain"
sa="$(docker compose exec -T postgres psql -U emprit_admin -d emprit -tAc "SELECT count(*) FROM users WHERE role='superadmin' AND status='active' AND mfa_enrolled" 2>/dev/null)"
[ "${sa:-0}" -ge 1 ] && pass "$sa superadmin(s) with MFA enrolled" || warn "no active superadmin with MFA enrolled"
latest="$(ls -1t backups/*.dump 2>/dev/null | head -1)"
if [ -n "$latest" ] && [ -n "$(find "$latest" -mtime -1 2>/dev/null)" ]; then pass "recent backup: $latest"; else warn "no backup in the last 24 h (schedule scripts/backup.sh)"; fi

echo "== Summary: $FAIL fail, $WARN warning(s)"
[ "$FAIL" -eq 0 ]
