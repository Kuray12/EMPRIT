# Operations runbook

This runbook is for the people who operate an EMPRIT installation. Commands run from the installation directory.

## 1. Go-live checklist

Run `./scripts/preflight.sh` and resolve every **FAIL**. Then confirm each line:

| # | Item | How |
| --- | --- | --- |
| 1 | Production mode, MFA enforced | `.env`: `EMPRIT_ENV=production`, `EMPRIT_DEV_SKIP_MFA=false`, `EMPRIT_SCAN_ALLOW_PRIVATE=false` (the API refuses to start with development flags in production) |
| 2 | Real hostname and trusted certificate | `EMPRIT_PUBLIC_URL=https://emprit.example.com`; place `tls.crt` (full chain) and `tls.key` in the `certs` volume (`docker compose cp tls.crt web:/etc/nginx/certs/` then `docker compose restart web`) |
| 3 | `.env` protected | `chmod 600 .env`; keep a copy of `EMPRIT_DATA_KEY` and `EMPRIT_SECRET_KEY` in a vault |
| 4 | Two Superadmins with MFA | `docker compose exec api python -m app.cli create-superadmin …` twice; both enrol MFA |
| 5 | SMTP | `EMPRIT_SMTP_*` so invitations, password resets, scheduled reports and notifications are emailed |
| 6 | Backups scheduled and restorable | cron `scripts/backup.sh` (§3); run `scripts/restore-drill.sh` once and after every upgrade |
| 7 | Security gate | `./scripts/security-check.sh` passes (tests, static analysis, dependency advisories) |
| 8 | Firewall | Only 443 (and 80 for the redirect) reachable from users; outbound HTTPS allowed for scanning targets, intelligence feeds (NVD, CISA, FIRST, GitHub, ransomware.live, OpenPhish, crt.sh, RDAP, news feeds) and webhooks |
| 9 | Scope verification | Each organization verifies its domains (DNS TXT / HTTP file) before scanning |
| 10 | Test containers stopped | `docker compose stop scan-target` (test profile only) |

## 2. Sizing and limits

| Profile | Organizations / assets | Host | Notes |
| --- | --- | --- | --- |
| Small | ≤ 10 / ≤ 2,000 | 4 vCPU, 8 GB, 50 GB SSD | defaults |
| Medium | ≤ 50 / ≤ 20,000 | 8 vCPU, 16 GB, 200 GB SSD | `EMPRIT_API_WORKERS=4`; add scanner replicas (`docker compose up -d --scale scanner=2`) |
| Large | > 50 | split DB onto its own host | PostgreSQL tuning (`shared_buffers`, `work_mem`), external backups |

Container memory limits are set in `docker-compose.yml` and can be raised with `EMPRIT_API_MEM`, `EMPRIT_WORKER_MEM`,
`EMPRIT_SCANNER_MEM`, `EMPRIT_VALIDATOR_MEM`, `EMPRIT_POSTGRES_MEM`, `EMPRIT_REDIS_MEM`, `EMPRIT_WEB_MEM`.
Measured performance is in `docs/phases/phase-8.md`.

Rate limits: nginx allows 10 credential requests per minute per address (burst 10) and 30 API requests per second
per address (burst 60); the API adds per-account login limits and 600 requests per minute per API key
(`EMPRIT_API_KEY_RATE_PER_MINUTE`).

## 3. Backup and restore

```bash
./scripts/backup.sh                       # → backups/emprit-<UTC>.dump, .keys, .sha256
./scripts/restore-drill.sh                # restores the newest backup into a throw-away database and verifies it
./scripts/restore.sh backups/emprit-<UTC>.dump   # REPLACES the live database (asks for confirmation)
```

* Schedule daily: `0 2 * * * cd /opt/emprit && ./scripts/backup.sh >> backups/backup.log 2>&1`, copy `backups/`
  off the host, and keep the `.keys` file **separately** from the `.dump` (it decrypts MFA secrets).
* What the database backup contains: every organization, user, finding, evidence record, report (PDF), rating
  history, audit log and intelligence cache. Not contained (and not needed): Redis (rate-limit counters, job
  queue), the `engines` volume (managed engine versions can be reinstalled; images keep built-in engines) and the
  self-signed certificate (regenerated; keep your own CA certificate files).
* The drill checks the dump checksum, schema version, audit hash chain, row-level security on all tenant tables
  and that the runtime role sees no data without a tenant context.

## 4. Upgrades

1. `./scripts/backup.sh` and `./scripts/restore-drill.sh`.
2. Pull or build the new images (`docker compose build` / registry pull) — tags are versioned.
3. `docker compose up -d` — the `migrate` service applies forward-only migrations before the API starts.
4. `./scripts/preflight.sh`; check *Administration → Updates* (component versions, worker heartbeats) and verify
   the audit chain (*Audit Log → Verify integrity*).
5. Rollback: redeploy the previous image tags; if a migration ran, restore the backup taken in step 1.

Engines and intelligence feeds are updated separately in *Administration → Engines / Updates* without platform
upgrades.

## 5. Monitoring

| Signal | Where |
| --- | --- |
| Container health | `docker compose ps` — api (HTTP), worker / scanner / validator (Redis heartbeats ≤ 3 min), postgres, redis, web |
| Platform health | *Administration → Updates* (worker heartbeats, engine health, feed status) and `GET /api/v1/platform/health` |
| Readiness (internal only) | `http://api:8000/api/health/ready` from inside the Docker network (blocked at nginx) |
| Logs | `docker compose logs <service>` (JSON files rotated at 10 MB × 5); ship with a Docker logging driver if centralised logging is required |
| Security events | Audit log (`authz.denied`, `authz.cross_tenant_denied`, `auth.login_failed`, `platform.tenant_context_entered`) — forward with a webhook or export |
| Integrity | Daily audit-chain verification job; *Audit Log → Verify integrity* |

## 6. Incident procedures

* **Suspected account compromise** — Superadmin: suspend the user (sessions are revoked immediately), reset MFA,
  review the user's audit trail, rotate API keys of the organization.
* **Lost `EMPRIT_SECRET_KEY`** — every session and token becomes invalid; users sign in again. Report HMACs no
  longer verify (re-generate reports).
* **Lost `EMPRIT_DATA_KEY`** — enrolled authenticators and webhook secrets cannot be decrypted; restore the key from the
  vault. Without it, reset MFA for every user and recreate webhooks.
* **Audit chain broken** — treat as tampering: preserve the database, export the log, compare with the latest backup
  (the drill reports where the chain breaks), investigate database-level access.
* **Scanner abuse concern** — scans only run against verified scope; pause by `docker compose stop scanner`, review
  `scan.*` audit events.

## 7. White-label branding (MSSP)

Superadmins rename the product and replace the logo in *Administration → Settings → White-label branding*
(API: `PUT /api/v1/platform/branding`, `POST/DELETE /api/v1/platform/branding/logo`; permission
`platform.settings.manage`, Superadmin only). The brand is used in the interface, the sign-in page, emails, webhook
messages, authenticator-app labels of newly enrolled users, report file names and PDFs. Product names allow letters,
digits, spaces and `. , & ' ( ) + -`; logos are PNG/JPEG up to 512 KB, re-encoded as PNG (max 512×512). Every change is
audited (`platform.branding_*`). *Restore default* returns to the EMPRIT brand.
