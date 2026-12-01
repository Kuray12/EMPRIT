<p align="center">
  <img src="frontend/public/brand/emprit-logo-full.png" alt="EMPRIT" height="96">
</p>

<h1 align="center">EMPRIT</h1>
<p align="center"><b>Cybersecurity Intelligence Platform</b> — <i>Discover. Analyze. Validate. Improve.</i></p>

<p align="center">
  <img alt="version" src="https://img.shields.io/badge/version-1.0.0-0b1118">
  <img alt="python" src="https://img.shields.io/badge/python-3.12-3776ab">
  <img alt="react" src="https://img.shields.io/badge/react-18-149eca">
  <img alt="postgresql" src="https://img.shields.io/badge/postgresql-16%20%C2%B7%20RLS-336791">
  <img alt="deploy" src="https://img.shields.io/badge/deploy-docker%20compose-2496ed">
</p>

EMPRIT is a **self-hosted, multi-tenant** platform for **external attack surface management (EASM)**,
vulnerability and threat intelligence, evidence-based finding validation and continuous security-posture
improvement. It is designed for security teams and **managed security service providers (MSSPs)** that operate
many customer organizations from one installation, with strict tenant isolation and full white-label branding.

```
DISCOVER → ASSESS → ANALYZE → SCORE → RECOMMEND → REMEDIATE → VALIDATE → IMPROVE
   ASM      audit     intel    rating     plan        owners     validators   trend
```

---

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Security model](#security-model)
- [Requirements](#requirements)
- [Installation](#installation)
- [Configuration](#configuration)
- [Operations](#operations)
- [Development](#development)
- [Project structure](#project-structure)
- [Documentation](#documentation)
- [Limitations and roadmap](#limitations-and-roadmap)
- [License](#license)

---

## Features

| Area | Capabilities |
| --- | --- |
| **Attack surface management** | Scope authorisation (DNS TXT / HTTP file / admin attestation), subdomain discovery (subfinder, certificate transparency), DNS resolution, port discovery (naabu) with service and version detection (Nmap), web/TLS/DNS/e-mail security checks, cloud storage and exposure checks, API discovery (OpenAPI, GraphQL) with OWASP API Top 10 indicators, asset inventory with change tracking |
| **Vulnerability intelligence** | NVD, CISA KEV, FIRST EPSS and GitHub advisories; software fingerprinting; CVE correlation and risk-based prioritisation; opt-in active verification with curated, non-destructive Nuclei templates |
| **Validation engine** | Every finding is resolved only with fresh positive evidence: targeted *Resolve & Revalidate*, before/after evidence comparison, scheduled regression checks, SLA and ownership tracking |
| **Threat intelligence** | Ransomware groups and leak-site claims (ransomware.live, MITRE ATT&CK), brand monitoring (look-alike domains, CT logs, phishing feeds), phishing analyzer (URL, domain, e-mail headers), cyber-news relevance |
| **Security posture** | Explainable, coverage-aware security rating (0-100, A-F) with history and reasons for every change; gap analysis and improvement plan with simulated impact; remediation management |
| **Reporting** | 9 PDF report categories, schedules and e-mail delivery, per-organization branding, SHA-256 + HMAC integrity verification, audit-log PDF/CSV/JSON export |
| **Integrations** | Scoped API keys, HMAC-signed webhooks (JSON, Slack, Teams), e-mail notifications |
| **Operations** | Engine manager (verified installs, rollback), update manager, audit retention with chain anchors, health dashboard |
| **Multi-tenancy & MSSP** | Organizations isolated by PostgreSQL row-level security, Superadmin organization context, white-label product name and logo |

Modules without a data source are shown as **Planned** — the platform never displays sample or fabricated data.

---

## Architecture

A **modular monolith API** with independently scalable background services, deployed with Docker Compose.

```mermaid
flowchart LR
  B[Browser] -- HTTPS --> W["web<br/>nginx · TLS · CSP · SPA"]
  W -- /api --> A["api<br/>FastAPI"]
  A -- RLS-scoped SQL --> P[("PostgreSQL 16<br/>row-level security<br/>audit hash chain")]
  A -- rate limits · queue --> R[("Redis 7")]
  K["worker<br/>arq cron: feeds, schedules,<br/>reports, webhooks, retention"] --> P & R
  S["scanner<br/>discovery & audit pipeline<br/>subfinder · dnsx · httpx · naabu · nmap · nuclei"] --> P
  V["validator<br/>targeted revalidation"] --> P
  S & V -- verified scope only --> T((Authorised<br/>targets))
  K -- feeds --> F((NVD · KEV · EPSS · GHSA<br/>ransomware.live · ATT&CK · CT))
```

| Service | Image | Role |
| --- | --- | --- |
| `web` | `emprit/web` (nginx) | TLS termination, security headers, strict CSP, rate limits, SPA, reverse proxy. **Only service with published ports.** |
| `api` | `emprit/backend` | REST API: authentication, authorisation, tenant scoping, audit |
| `worker` | `emprit/backend` | Scheduled jobs: intelligence feeds, scan/report schedules, notifications, rating, retention, audit-chain verification |
| `scanner` | `emprit/scanner` | Scan pipeline with bundled engines (checksum-pinned ProjectDiscovery binaries, Nmap from the Debian archive); one scan at a time per replica |
| `validator` | `emprit/scanner` | Targeted revalidations, kept separate so they never wait behind long scans |
| `migrate` | `emprit/backend` | One-shot, forward-only Alembic migrations as schema owner before the API starts |
| `postgres` | `postgres:16` | System of record; three roles (admin, schema owner, non-owner runtime role) |
| `redis` | `redis:7` | Job queue, rate limiting, heartbeats |

**Tech stack:** Python 3.12, FastAPI, SQLAlchemy 2, Alembic, arq · PostgreSQL 16, Redis 7 · React 18, TypeScript,
Vite, TanStack Query · WeasyPrint (PDF) · ProjectDiscovery engines, Nmap · nginx · Docker Compose.

Details: [docs/architecture.md](docs/architecture.md).

---

## Security model

- **Tenant isolation in the database:** every tenant table has PostgreSQL row-level security. The runtime role is
  not the table owner and cannot bypass RLS; the tenant context comes only from the server-side session.
- **Identity:** Argon2id passwords, mandatory TOTP MFA with replay protection, single-use recovery codes, account
  lockout, server-side sessions (`__Host-` HttpOnly SameSite=Strict cookies), double-submit CSRF protection,
  step-up re-authentication for sensitive actions.
- **Roles:** Superadmin (platform), Company Administrator, Security Analyst. The permission matrix is enforced on
  every route and verified by a test derived from the route table.
- **Tamper-evident audit log:** append-only, SHA-256 hash chain computed inside PostgreSQL.
- **Safe scanning:** only verified scope; private, loopback and link-local addresses refused; connections pinned to
  validated IPs; non-destructive defaults, opt-in active testing, rate limits, scan windows, emergency stop.
- **Unprivileged engines:** Nmap runs as a TCP connect scan with version probes only (`-sT -sV --unprivileged`,
  no NSE scripts, no OS detection) on ports already found open, so the scanner needs no raw-socket capability.
- **Hardened containers:** non-root, read-only root filesystems, all capabilities dropped, no-new-privileges,
  memory/PID limits; engines run without platform secrets.
- **Verified:** release security gate (`make security-check`) and an independent source audit — see
  [docs/security-audit-run-1.md](docs/security-audit-run-1.md) and [SECURITY.md](SECURITY.md).

---

## Requirements

### Hardware

| Profile | Organizations / assets | CPU | RAM | Disk (SSD) |
| --- | --- | --- | --- | --- |
| Evaluation | a few / < 500 | 2 vCPU | 4 GB | 30 GB |
| **Small (recommended minimum for production)** | ≤ 10 / ≤ 2,000 | 4 vCPU | 8 GB | 50 GB |
| Medium | ≤ 50 / ≤ 20,000 | 8 vCPU | 16 GB | 200 GB |
| Large | > 50 | split PostgreSQL onto its own host, add scanner replicas | | |

Container memory **limits** (defaults, configurable): PostgreSQL 2 GB, worker 2 GB, scanner 2 GB, API 1 GB,
validator 1 GB, Redis 512 MB, web 256 MB. Images take about **2.3 GB** (scanner 0.93 GB, PostgreSQL 0.64 GB,
backend 0.5 GB, web 0.1 GB, Redis 0.06 GB); plan additional space for the database, reports and backups.

### Software

| Component | Version |
| --- | --- |
| Operating system | Linux x86_64/arm64 (Ubuntu 22.04+, Debian 12+, RHEL/Rocky/Alma 9, Fedora) for production; Windows 10/11 or macOS with Docker Desktop for evaluation |
| Docker Engine | 24 or newer, with the **Compose v2** plugin (installed automatically by the installer on Linux) |
| Tools | `openssl`, `curl` (installed by the installer) |

### Network

| Direction | Port / destination | Purpose |
| --- | --- | --- |
| Inbound | TCP **443** (default `8443`) | Web interface and API (HTTPS) |
| Inbound | TCP **80** (default `8080`) | Redirect to HTTPS (optional) |
| Outbound | Docker Hub, PyPI, npm, GitHub | Image builds (install and upgrades) |
| Outbound | Authorised scan targets | Scanning and validation (scope-verified only) |
| Outbound | nvd.nist.gov, cisa.gov, first.org, api.github.com, ransomware.live, crt.sh, rdap.org, openphish.com, news RSS feeds | Intelligence feeds |
| Outbound | SMTP server, webhook receivers | E-mail and integrations (optional) |

PostgreSQL and Redis are never exposed outside the Docker network.

---

## Installation

### One-command install

```bash
git clone https://github.com/Kuray12/EMPRIT.git && cd emprit

# Linux / macOS
sudo ./scripts/install.sh

# unattended
sudo ./scripts/install.sh --email admin@example.com --name "Admin Name" \
     --public-url https://emprit.example.com --yes

# Windows (PowerShell, Docker Desktop)
powershell -ExecutionPolicy Bypass -File scripts\install.ps1
```

The installer:

1. **Installs dependencies.** Docker Engine and the Compose plugin come from Docker's official repository
   (apt/dnf), plus `openssl` and `curl`. On Windows it installs Docker Desktop with `winget`.
2. **Generates `.env`** with random secrets (`chmod 600`). An existing `.env` is never overwritten.
3. **Builds and starts** the stack and waits until all services are healthy. The first build takes several minutes.
4. **Creates the first Superadmin with a temporary password**, printed **once** on the terminal and never stored in
   plain text.

### First sign-in

1. Open the public URL (default `https://localhost:8443`). Until you install your own certificate, the browser warns
   about the self-signed certificate.
2. Sign in with the e-mail and temporary password.
3. Enrol multi-factor authentication with an authenticator app and store the recovery codes.
4. Set your own password. Nothing else is accessible until you do. An unused temporary password expires after 24 hours.
5. Create organizations (*Administration → Organizations*) and invite users.

### Manual install

```bash
./scripts/generate-env.sh                         # or scripts\generate-env.ps1 on Windows
docker compose up -d --build
docker compose exec api python -m app.cli create-superadmin \
    --email admin@example.com --name "Admin Name" --temporary-password
```

### Go-live checklist

```bash
./scripts/preflight.sh      # must report no FAIL
```

Before production, set `EMPRIT_ENV=production` and `EMPRIT_PUBLIC_URL`, install a trusted TLS certificate, configure
SMTP, create a second Superadmin and schedule backups. The full checklist is in [docs/operations.md](docs/operations.md).

---

## Configuration

All configuration is in `.env` (template: [.env.example](.env.example)). Compose refuses to start without the
required secrets; there are no default credentials.

| Variable | Default | Purpose |
| --- | --- | --- |
| `EMPRIT_PUBLIC_URL` | `https://localhost:8443` | External URL used in e-mails and links |
| `EMPRIT_HTTPS_PORT` / `EMPRIT_HTTP_PORT` | `8443` / `8080` | Published ports |
| `EMPRIT_TLS_CN` | `localhost` | Name of the self-signed certificate generated on first start |
| `EMPRIT_ENV` | `production` | `development` enables development-only flags (refused in production) |
| `EMPRIT_SECRET_KEY`, `EMPRIT_DATA_KEY` | generated | Session/token HMAC key and AES-256-GCM key for stored secrets — **back these up** |
| `EMPRIT_DB_*_PASSWORD`, `EMPRIT_REDIS_PASSWORD` | generated | Database roles and Redis password |
| `EMPRIT_SMTP_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD`, `_FROM` | — | E-mail (invitations, resets, reports, notifications) |
| `EMPRIT_SESSION_IDLE_MINUTES` / `_ABSOLUTE_HOURS` | `30` / `12` | Session lifetime |
| `EMPRIT_NVD_API_KEY`, `EMPRIT_GITHUB_TOKEN` | — | Higher rate limits for intelligence feeds (optional) |
| `EMPRIT_API_WORKERS` | `2` | API processes (about one per CPU core) |
| `EMPRIT_API_KEY_RATE_PER_MINUTE` | `600` | Per-API-key rate limit |
| `EMPRIT_EXPOSE_API_DOCS` | `false` | Interactive OpenAPI docs at `/api/docs` |
| `EMPRIT_*_MEM` | see compose | Per-service memory limits |

To install your own certificate, place `tls.crt` (full chain) and `tls.key` in the `certs` volume and restart
`web`. White-label branding is configured in the UI (*Administration → Settings*).

---

## Operations

```bash
make help              # list all tasks
make ps                # service status
make logs SERVICE=api  # follow logs
make backup            # database backup (+ keys file) to backups/
make restore-drill     # restore the newest backup into a throw-away database and verify it
make preflight         # go-live / post-upgrade checks
make security-check    # release security gate
```

**Upgrades:** take a backup and run a restore drill, pull or build the new version, then run `docker compose up -d`.
Migrations run automatically before the API starts. Finish with `make preflight`. Monitoring, incident procedures
and sizing are covered in [docs/operations.md](docs/operations.md).

---

## Development

```bash
./scripts/generate-env.sh && docker compose up -d --build
make test              # backend tests against real PostgreSQL (RLS) and Redis
make frontend-check    # strict TypeScript build of the SPA
cd frontend && npm ci && npm run dev   # SPA dev server on :5173 (proxies /api)
```

Conventions (RLS for every tenant table, `require(P.…)` + `tx(ctx)` on every route, audited sensitive actions, no
fabricated data) are in [docs/developer-guide.md](docs/developer-guide.md). See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Project structure

```
emprit/
├── backend/
│   ├── app/
│   │   ├── main.py            # FastAPI app, security middleware, router registration
│   │   ├── config.py          # settings from environment
│   │   ├── db.py              # RLS-scoped transactions
│   │   ├── permissions.py     # role → permission matrix
│   │   ├── api/routes/        # HTTP routers (auth, users, scope, assets, scans, findings, ...)
│   │   ├── auth/              # sessions, security context, account lifecycle
│   │   ├── security/          # passwords, tokens, encryption, TOTP
│   │   ├── models/            # ORM models (core, asm, intel, threat, posture, ops)
│   │   ├── scanning/          # scan pipeline, checks, engines, engine manager
│   │   ├── revalidation/      # validators and validation engine
│   │   ├── intel/             # vulnerability feeds and correlation
│   │   ├── threat/            # ransomware, brand, phishing, news
│   │   ├── posture/           # security rating and improvement plan
│   │   ├── reports/           # PDF reports (templates, rendering, integrity)
│   │   ├── integrations/      # API keys, webhooks, events
│   │   ├── worker.py          # scheduled jobs (arq)
│   │   └── cli.py             # operator CLI
│   ├── alembic/               # database migrations (RLS policies, grants, triggers)
│   ├── tests/                 # pytest suite (real PostgreSQL + Redis)
│   └── Dockerfile             # backend and scanner images
├── frontend/
│   ├── src/
│   │   ├── pages/             # one screen per file
│   │   ├── components/        # shell, brand, UI primitives
│   │   ├── api/               # API client, types, hooks
│   │   └── auth/              # session, re-auth, organization context
│   ├── nginx/                 # production nginx config and TLS bootstrap
│   └── Dockerfile
├── deploy/                    # PostgreSQL init, test target
├── scripts/                   # install, env, backup/restore, preflight, security gate, perf
├── docs/                      # architecture, operations, security, phase reports
├── brand/                     # logo source and asset generator
├── docker-compose.yml
├── Makefile
└── .env.example
```

---

## Documentation

| Document | Contents |
| --- | --- |
| [docs/installation.md](docs/installation.md) | Installation and administrator guide |
| [docs/operations.md](docs/operations.md) | Go-live checklist, sizing, backup/restore, upgrades, monitoring, incidents, white-label |
| [docs/architecture.md](docs/architecture.md) | System and module architecture, scanning workflow, finding lifecycle, rating methodology |
| [docs/database.md](docs/database.md) | Schema, roles and migrations |
| [docs/tenant-isolation.md](docs/tenant-isolation.md) | Multi-tenancy and RLS design |
| [docs/rbac-matrix.md](docs/rbac-matrix.md) | Roles and permissions |
| [docs/api.md](docs/api.md) | REST API reference |
| [docs/security-testing.md](docs/security-testing.md) | Security controls and verification |
| [docs/security-audit-run-1.md](docs/security-audit-run-1.md) | Latest security audit and remediation |
| [docs/developer-guide.md](docs/developer-guide.md) | Conventions, tests, migrations |
| [docs/design-system.md](docs/design-system.md) | UI design system |
| [docs/third-party.md](docs/third-party.md) | Third-party components and licences |
| [docs/phases/](docs/phases/) | Delivery report for each phase |

---

## Limitations and roadmap

- Single-host Docker Compose deployment; no built-in high availability (database replication, multiple API hosts).
- Discovery relies on DNS, certificate transparency and passive sources, not on internet-wide scan datasets.
- Engine updates are verified against the release checksum and a digest pinned on first install. Upstream signature
  verification is planned.
- Planned: WebAuthn/passkeys, e-mail OTP, horizontal scanner scheduling.

---

## License

Third-party engines keep their own licences; see [docs/third-party.md](docs/third-party.md) (Nmap is installed from
the Debian archive at build time and is covered by the Nmap Public Source License).

No license has been chosen yet. All rights reserved by the authors until a `LICENSE` file is added.
