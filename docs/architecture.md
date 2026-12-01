# EMPRIT architecture

## 1. Product architecture

EMPRIT is organised around one workflow and one shared data spine:

```
DISCOVER → ASSESS → ANALYZE → SCORE → RECOMMEND → REMEDIATE → VALIDATE → IMPROVE
   ASM      audit     intel    rating    plan        owners     validators   trend
```

Every module writes into the same normalised objects — **Asset**, **Finding**, **Evidence**,
**Validation**, **Rating snapshot** — so that a CVE from Vulnerability Intelligence, a missing HSTS header
from ASM and a lookalike domain from Brand Monitoring all flow through the same finding lifecycle,
the same Resolve & Revalidate engine and the same Security Rating.

| Layer | Modules |
| --- | --- |
| Attack surface | Asset Inventory, ASM, API Security, DNS & TLS, Security Findings |
| Threat intelligence | Vulnerability Intelligence, Ransomware, Brand Monitoring, Phishing Analyzer, Cyber News |
| Security posture | Security Rating, Improvement Plan, Remediation Management |
| Operations | Scan Management, Report Generation, Audit & Activity Logs |
| Administration | Users, Organizations, Integrations, Engines, Update Manager, Platform Settings |

## 2. System architecture

A **modular monolith** API with independently scalable workers. No Kubernetes or service mesh is required.

```mermaid
flowchart LR
  B[Browser] -- HTTPS --> W[web: nginx<br/>TLS, CSP, SPA]
  W -- /api --> A[api: FastAPI<br/>modular monolith]
  A -- RLS-scoped SQL --> P[(PostgreSQL 16<br/>RLS · audit hash chain)]
  A -- rate limits · queue --> R[(Redis 7)]
  K[worker: arq<br/>housekeeping · Phase 2+: scan orchestration] --> R
  K --> P
  subgraph Phase 2+
    D[discovery workers<br/>subfinder · amass · dnsx · httpx · naabu]
    U[audit workers<br/>nuclei · testssl.sh · custom validators]
    I[intel workers<br/>NVD · CISA KEV · EPSS · GHSA]
    O[(object storage<br/>evidence · reports)]
  end
  K -.dispatch.-> D & U & I
  D & U -.results.-> P
  U -.evidence.-> O
```

| Service | Phase 1 role | Notes |
| --- | --- | --- |
| `web` | nginx: TLS termination (self-signed on first start), HSTS, strict CSP, SPA, reverse proxy | Only service with published ports |
| `api` | REST API, authN/authZ, tenant scoping, audit | Read-only root FS, all capabilities dropped |
| `worker` | Heartbeat, credential purge, nightly audit-chain verification | Same image as `api` |
| `migrate` | One-shot Alembic migration as schema owner | API starts only after success |
| `postgres` | System of record, RLS, append-only audit | Three roles: admin (init only), owner (migrations), app (runtime) |
| `redis` | Rate limiting, job queue, worker heartbeat | Password protected, AOF persistence |

### Module boundaries inside the monolith

```
backend/app/
  main.py            FastAPI app, security middleware (CSRF, headers), router registration
  config.py          settings from environment (validated; refuses dev flags in production)
  db.py              scoped transactions (RLS context), NUL sanitising before flush
  permissions.py     role → permission matrix        modules_registry.py   delivered modules
  api/routes/        HTTP routers, one module per area (auth, users, tenants, scope, assets, scans,
                     findings, validation, intel, threat, posture, reports, integrations, operations, ...)
  auth/              sessions, security context dependencies, account lifecycle
  security/          Argon2id passwords, keyed tokens, AES-GCM secrets, TOTP
  models/            SQLAlchemy models: core, asm, intel, threat, posture, ops
  scanning/          scope, discovery/audit pipeline, built-in checks, engine wrappers, engine manager
  revalidation/      validator registry, validation engine and runner (separate service)
  intel/             CVE/KEV/EPSS/GHSA feeds, product identification, correlation, prioritisation
  threat/            ransomware, ATT&CK, brand monitoring, phishing analyzer, news feeds
  posture/           security rating engine and improvement plan
  reports/           report data, Jinja templates, WeasyPrint rendering, integrity signatures
  integrations/      API keys, signed webhooks, event outbox
  branding.py        white-label (MSSP) product name and logo
  audit.py           audit writer (audit_append in SQL)      worker.py   arq cron jobs
  cli.py             operator CLI (create-superadmin, verify-audit)
```

Every router depends on `require(P.…)` for authorisation and `tx(ctx)` for tenant-scoped transactions;
workers open `scoped_tx("tenant", tenant_id)` so RLS applies inside workers too. Nothing reads tenant
identity from the request body.

## 3. Worker and engine architecture (Phase 2 design)

- **Engines are bundled** in pinned worker images (`emprit/worker-discovery`, `emprit/worker-audit`). Users
  never install scanners. Each binary is downloaded from its official release at image-build time and its
  checksum/signature is verified in the Dockerfile.
- **Engine registry** (`engines` table): name, version, image digest, health, last self-test. Each engine
  exposes a self-test job; the Engine Management page shows real health from those results.
- **Job envelope** (Redis/arq): `{job_id, tenant_id, scan_id, scope_snapshot_id, engine, params, limits}`.
  `tenant_id` is set by the orchestrator from the scan record, never from user input. Workers open DB
  transactions with `scoped_tx("tenant", tenant_id)` so RLS applies inside workers too.
- **Scope enforcement in the worker**: before any network action the worker re-checks every target against
  the persisted, authorised scope snapshot (domain suffixes, CIDRs, exclusions). A target outside scope is
  dropped and audited — the frontend cannot widen scope by crafting requests.
- **Safety controls**: per-tenant concurrency and rate limits, scan windows, exclusions, non-destructive
  default profiles, explicit opt-in for active tests, and an emergency stop (`scan.cancel` flag polled by
  workers between targets plus SIGTERM to engine processes).
- **Updates** (Phase 7): engine images are swapped only between jobs; the update manager pulls a new pinned
  digest, runs the engine self-test, then promotes or rolls back.

## 4. Scanning workflow (Phase 2 design)

| Phase | Output |
| --- | --- |
| 1 Asset discovery | Assets + relationships with attribution confidence (confirmed / inferred) |
| 2 Automated security audit | Raw observations from audit engines |
| 3 Risk analysis | Context: exposure, criticality, KEV/EPSS where applicable |
| 4 Finding generation | Normalised, deduplicated findings keyed by `(tenant, asset, rule_id, location)` |
| 5 Remediation recommendations | Rule-authored guidance, technology-aware templates |
| 6 Evidence storage | Request/response excerpts, certificates, DNS answers — secrets redacted at capture |

## 5. Finding lifecycle and validation engine (Phase 2/4 design)

```
Open ──► In Progress ──► Pending Validation ──► Resolved
  ▲            │                 │  (validator: fixed, with fresh positive evidence)
  │            │                 ├──► Open (validator: still present)
  │            │                 └──► Unable to Verify (timeout / unreachable / inconclusive)
  └── Reopened ◄──────── Resolved (regression detected by later scan or scheduled revalidation)
Accepted Risk / False Positive: analyst decisions with justification, expiry and audit trail
```

- Each scanner rule declares its **validator** (`rule_id → validator_key`) in a data-driven registry
  (`app/revalidation/registry.py`). Targeted revalidations run in the separate `validator` service
  (`python -m app.revalidation.runner`, scanner image) so they are not queued behind long scans.
  A rule without a validator cannot be marked Resolved automatically.
- **Resolve & Revalidate** runs only the targeted validator, stores fresh evidence, diffs it against the
  previous evidence, and transitions status. Timeouts and inconclusive responses are `Unable to Verify`,
  never `Resolved`.
- Only validator-confirmed outcomes may raise the Security Rating.

## 6. Security rating methodology (Phase 6 design, constraints already enforced)

- Score 0–100 with grades A (90–100), B (80–89), C (70–79), D (60–69), F (0–59).
- Default component weights (configurable): ASM 25, Vulnerability Intelligence 25, API Security 15,
  DNS/TLS 10, Brand & Phishing 10, Ransomware 10, Security Hygiene 5.
- **Coverage-aware**: a component without assessment coverage contributes no points; the overall score is
  withheld (N/A) below a minimum coverage threshold. Phase 1 already returns `score: null,
  status: insufficient_coverage` instead of any number.
- Every snapshot stores its inputs and the reasons for change, so each movement is explainable.

## 7. Key design decisions

| Decision | Rationale |
| --- | --- |
| Modular monolith + workers | One deployable, simple operations; workers scale independently for scanning |
| PostgreSQL RLS as the isolation backstop | A forgotten `WHERE tenant_id = …` cannot leak data; isolation holds inside workers too |
| Audit chain computed inside PostgreSQL | The app role cannot write or forge rows; hash order equals commit order |
| Server-side opaque sessions | Instant revocation (suspend, role change, password reset), no token theft window |
| Tokens in URL fragments | Activation/reset tokens never reach server or proxy access logs |
| No email ⇒ one-time link to admin | Air-gapped installs still work without storing or logging credentials |
