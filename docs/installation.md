# Installation & administrator guide

## Requirements

- Docker Engine 24+ with Compose v2 (Docker Desktop on Windows/macOS works for evaluation)
- 2 vCPU / 4 GB RAM for Phase 1 (scanning workers in later phases need more)
- Outbound internet only for image builds (and, from Phase 2, for scanning authorised targets)

## Install (one command)

```bash
git clone <repository> emprit && cd emprit
sudo ./scripts/install.sh                     # Linux/macOS; interactive
sudo ./scripts/install.sh --email you@example.com --name "Your Name" --public-url https://emprit.example.com --yes
powershell -ExecutionPolicy Bypass -File scripts\install.ps1      # Windows (Docker Desktop)
```

The installer:

1. **Checks and installs dependencies.** Docker Engine with the Compose plugin comes from Docker's official
   repository (Debian/Ubuntu via apt, RHEL/Rocky/Alma/Fedora via dnf), plus `openssl` and `curl`. On Windows it
   installs Docker Desktop with `winget`, after which you start Docker Desktop and run the installer again. On macOS,
   install Docker Desktop first. It also warns if RAM is below 8 GB or free disk below 20 GB. Use `--skip-deps` to
   manage dependencies yourself.
2. **Creates `.env`** with freshly generated secrets (`chmod 600`). An existing `.env` is never overwritten.
   `--public-url` also sets the certificate name.
3. **Builds and starts** the stack and waits until the services are healthy.
4. **Creates the first Superadmin with a temporary password.** The password is printed **once** on the terminal and
   never written to a file, log or the database (only its Argon2id hash). At first sign-in the Superadmin must enrol
   multi-factor authentication and then set their own password. Nothing else is accessible until they do. An unused
   temporary password expires after 24 hours (`--valid-hours`, 1-168). If a Superadmin already exists, none is
   created, so re-running the installer is safe.

### Manual install

```bash
./scripts/generate-env.sh            # Windows: powershell -ExecutionPolicy Bypass -File scripts\generate-env.ps1
docker compose up -d --build
docker compose exec api python -m app.cli create-superadmin --email you@example.com --name "Your Name" --temporary-password
```

Without `--temporary-password` the command prints a one-time activation link instead (the user sets the password).
If a temporary password expired unused, create a new Superadmin or use an activation link.
Create at least two Superadmins so the platform never depends on one person.

### Then

1. **Organization Management → New organization** for each tenant.
2. **User Management → Invite user**: choose the organization and *Company Administrator*.
3. Without SMTP, copy the one-time link shown and deliver it over a trusted channel.

## Configuration (`.env`)

| Variable | Default | Meaning |
| --- | --- | --- |
| `EMPRIT_PUBLIC_URL` | `https://localhost:8443` | External URL; used to build activation/reset links |
| `EMPRIT_HTTPS_PORT` / `EMPRIT_HTTP_PORT` | 8443 / 8080 | Published ports (HTTP only redirects) |
| `EMPRIT_TLS_CN` | `localhost` | CN for the auto-generated self-signed certificate |
| `EMPRIT_SESSION_IDLE_MINUTES` | 30 | Idle timeout |
| `EMPRIT_SESSION_ABSOLUTE_HOURS` | 12 | Absolute session lifetime |
| `EMPRIT_ACTIVATION_TTL_HOURS` | 72 | Invitation link validity |
| `EMPRIT_PASSWORD_RESET_TTL_MINUTES` | 30 | Reset link validity |
| `EMPRIT_SMTP_*` | empty | Outbound email; STARTTLS on by default |
| `EMPRIT_EXPOSE_API_DOCS` | false | Serve `/api/docs` |

Secrets: `EMPRIT_SECRET_KEY` keys session/token hashing (rotating it signs everyone out and voids
outstanding links). `EMPRIT_DATA_KEY` encrypts MFA secrets — **if it is lost, every user must re-enrol MFA**.

### TLS certificate

On first start the `web` container generates a self-signed certificate into the `certs` volume. For
production, place your certificate chain and key as `tls.crt` and `tls.key` in that volume and restart
`web`:

```bash
docker compose cp fullchain.pem web:/etc/nginx/certs/tls.crt
docker compose cp privkey.pem  web:/etc/nginx/certs/tls.key
docker compose restart web
```

If you terminate TLS on an external load balancer instead, keep it forwarding to `web:443`, and set
`EMPRIT_TRUSTED_PROXY_HOPS` to the number of proxies that append to `X-Forwarded-For`.

## Backup and restore

```bash
./scripts/backup.sh                 # → backups/emprit-<UTC>.dump, .keys, .sha256
./scripts/restore.sh backups/emprit-<UTC>.dump
docker compose exec api python -m app.cli verify-audit
```

Store the `.keys` file separately from the dump (it holds `EMPRIT_DATA_KEY`/`EMPRIT_SECRET_KEY`). The target
installation's `.env` must carry the same two keys. Also back up the `certs` volume if you use your own
certificate there. Test restores regularly on a separate host.

## Upgrades

```bash
git pull
docker compose build && docker compose up -d   # migrate runs before the API starts
```

Take a backup first. Migrations are forward-only.

## Day-2 administration

| Task | Where |
| --- | --- |
| User locked out after failed attempts | User Management → user → *Unlock sign-in* (or wait 15 minutes) |
| User lost their phone | *Reset MFA* (requires your re-authentication); they re-enrol at next sign-in |
| User forgot password, no SMTP | *Issue password reset link* and deliver it securely |
| Remove access immediately | *Suspend* — sessions are revoked at once |
| Check audit integrity | Audit & Activity Logs → *Verify integrity* (Superadmin) or `python -m app.cli verify-audit`; the worker also verifies nightly at 02:30 UTC |
| Platform health | `GET /api/v1/platform/health` (DB, Redis, worker heartbeat) |
| Logs | `docker compose logs -f api worker web` — credentials, codes and tokens are never logged |

## Uninstall

`docker compose down` stops the stack. `docker compose down -v` **also deletes all data volumes**
(database, Redis, certificates) and cannot be undone.

## Production deployment

1. Generate `.env`, then set `EMPRIT_ENV=production`, `EMPRIT_PUBLIC_URL`, SMTP, and keep
   `EMPRIT_DEV_SKIP_MFA=false` / `EMPRIT_SCAN_ALLOW_PRIVATE=false`; `chmod 600 .env`.
2. Install a trusted certificate (`tls.crt` with the full chain and `tls.key`) in the `certs` volume.
3. `docker compose up -d --build`, create two Superadmins and enrol MFA.
4. `./scripts/preflight.sh` must report no FAIL; `./scripts/security-check.sh` must pass.
5. Schedule `./scripts/backup.sh` and run `./scripts/restore-drill.sh` once.

See `docs/operations.md` for sizing, upgrades, monitoring and incident procedures.
