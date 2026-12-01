# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately to the maintainers (do not open a public issue). Include the affected
version, a description, reproduction steps against your own installation and the impact you observed. We
acknowledge reports within 3 working days and coordinate disclosure once a fix is available.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |

## Security design and verification

- Design and controls: [docs/architecture.md](docs/architecture.md), [docs/tenant-isolation.md](docs/tenant-isolation.md),
  [docs/rbac-matrix.md](docs/rbac-matrix.md)
- Verification and release gate: [docs/security-testing.md](docs/security-testing.md) (`make security-check`)
- Latest audit and remediation: [docs/security-audit-run-1.md](docs/security-audit-run-1.md)
- Production hardening checklist: [docs/operations.md](docs/operations.md) and `scripts/preflight.sh`

## Scanning ethics

EMPRIT scans only targets whose ownership has been verified (DNS TXT record, HTTP file or administrator
attestation). Default profiles are non-destructive; active verification is opt-in per organization. Do not use
the platform against systems you are not authorised to test.
