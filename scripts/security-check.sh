#!/bin/sh
# Release security gate: automated security tests, static analysis and dependency audits.
# Usage: ./scripts/security-check.sh        (needs Docker and network access for the advisories databases)
set -u
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
rc=0
step() { printf "\n== %s\n" "$1"; }

step "Security test suite (route permission matrix, CSRF, authentication, RLS catalogue, tenant isolation)"
docker compose --profile test run --rm api-test pytest -q -p no:cacheprovider \
  tests/test_security_matrix.py tests/test_tenant_isolation.py tests/test_rbac_and_audit.py tests/test_auth.py \
  tests/test_pentest_fixes.py tests/test_branding.py 2>&1 | grep -v Fontconfig | tail -3 || rc=1
docker compose stop scan-target >/dev/null 2>&1 || true

step "Static analysis (bandit, medium and high severity)"
docker run --rm -v "$(pwd)/backend:/src:ro" python:3.12-slim-bookworm sh -c \
  "pip install -q bandit==1.8.0 >/dev/null 2>&1 && bandit -q -r /src/app -ll" || rc=1

step "Python dependency advisories (pip-audit)"
docker run --rm -v "$(pwd)/backend:/src:ro" python:3.12-slim-bookworm sh -c \
  "pip install -q pip-audit==2.7.3 >/dev/null 2>&1 && pip-audit -r /src/requirements.txt --progress-spinner off" || rc=1

step "JavaScript dependency advisories (npm audit)"
docker run --rm -v "$(pwd)/frontend:/src:ro" node:22-alpine sh -c \
  "cp -r /src /w && cd /w && npm ci --no-fund --no-audit >/dev/null 2>&1 && npm audit --audit-level=moderate" || rc=1

printf "\n== Result: %s\n" "$([ $rc -eq 0 ] && echo PASSED || echo FAILED)"
exit $rc
