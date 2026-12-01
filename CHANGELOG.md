# Changelog

All notable changes are documented here. Versions follow [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-01

### Added
- Nmap service and version detection (`-sT -sV`, unprivileged, no scripts) on open ports, as scan option
  "Service & version detection" (on in Full Security Audit and Vulnerability Assessment). Identified products and
  their CPEs feed the software inventory and CVE correlation, including databases and other non-web services.
- One-command installer (`scripts/install.sh`, `scripts/install.ps1`): installs Docker if missing, generates
  secrets, starts the stack and creates the first Superadmin with a temporary password (must be replaced at
  first sign-in after MFA enrolment; expires unused).
- White-label branding for MSSPs (product name, tagline, logo), Superadmin only.
- Production readiness (Phase 8): route-derived security test matrix, release security gate, performance
  tooling, backup/restore drill, preflight checks, operations runbook.
- Enterprise operations (Phase 7): PDF reports with integrity signatures, API keys, signed webhooks, engine
  and update management, audit retention with chain anchors.
- Security posture (Phase 6), threat intelligence (Phase 5), finding validation engine (Phase 4),
  vulnerability and API intelligence (Phase 3), attack surface management (Phase 2), platform foundation
  (Phase 1). See `docs/phases/`.

### Security
- Remediation of security audit run-1: 22 findings fixed, 3 mitigated, 1 accepted risk
  (see `docs/security-audit-run-1.md`).
- Dependencies and base images upgraded; no known advisories at release.

### Changed
- Backend layout: routers in `app/api/routes/`, models in the `app/models/` package.
- Company administrators no longer manage users, organizations or integrations (Superadmin only).
