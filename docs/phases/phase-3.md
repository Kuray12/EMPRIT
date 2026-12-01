# Phase 3 — Vulnerability & API intelligence: delivery report

**Date:** 2026-11-30 · **Version:** 0.3.0 · **Migration head:** `0005_api_spec_auth`

## What was implemented

### Vulnerability intelligence (spec §8)
- **Feeds** (no paid APIs): CISA KEV (daily, full catalogue), FIRST EPSS (daily, ~414k scores loaded with
  COPY), NVD CVE API 2.0 — every KEV CVE, incremental by last-modified, and per product present in any tenant's
  software inventory (`virtualMatchString`), respecting the public rate limit (optional `EMPRIT_NVD_API_KEY`
  raises it). GitHub Advisory Database is optional (`EMPRIT_GITHUB_TOKEN`) and shown as *not configured*
  without a token. Feed status, totals, last success and errors are visible; Superadmins can trigger a sync.
  The worker syncs hourly and on start, then re-correlates every tenant so new CVEs/KEV additions surface
  without waiting for a scan.
- **CVE intelligence** per CVE: description, CVSS (version, score, vector), EPSS score/percentile, KEV status
  with required action and ransomware use, CWE, affected products and version ranges, exploit references,
  GitHub advisories, references, and which of *your* assets are affected.
- **Software inventory**: products and versions from HTTP Server/X-Powered-By headers, httpx technology
  fingerprints, service banners (SSH/FTP/SMTP/POP3/IMAP — read-only, nothing sent) and product-identifying
  portals, mapped to NVD CPE vendor/product names (catalogue of 33 products). Distribution builds
  (Debian/Ubuntu/RHEL/…) are flagged as back-port candidates.
- **Asset correlation** with tolerant version-range matching (dotted numerics, letter suffixes, `p` patches,
  pre-releases). Classification exactly as the spec requires:
  *Potentially affected* (version in range, upstream build) · *Needs verification* (distribution build or
  product without version; version-less only for KEV CVEs) · *Confirmed vulnerable* (only by active
  verification) · *Fixed — verified* (later evidence shows a version outside every range → finding resolved).
  Evidence strength never silently decreases.
- **Prioritisation** (0–100, every component stored and shown): CVSS × 4.5, EPSS percentile × 20, KEV +20,
  public exploit reference +5, internet exposure +10, asset criticality −5…+10, evidence strength −12…0.
  **Asset criticality** (business impact) is editable per asset and immediately re-prioritises its findings.
- **Active verification**: Nuclei 3.11.1 with pinned templates 10.5.3 (http: cves, vulnerabilities, exposures,
  misconfiguration, takeovers), technology-aware automatic scan (`-as`), severity ≥ medium, DoS / intrusive /
  fuzzing / brute-force / default-login / credential templates excluded, no out-of-band callbacks, response
  bodies omitted, extracted values never stored. Runs only in the *Vulnerability Assessment* profile (or a
  custom profile with Nuclei) **and only when the organization has enabled active testing**. CVE-template
  matches upgrade the CVE finding to *Confirmed vulnerable*.

### API security (spec §7.4)
- **Discovery**: OpenAPI/Swagger (JSON/YAML at 10 well-known paths), GraphQL (4 paths, `__typename` probe),
  SOAP WSDL, public Postman collections, API paths referenced by same-origin JavaScript (shadow APIs).
- **Inventory**: API assets (REST/GraphQL/SOAP) with specification, security schemes, documented vs.
  undocumented endpoints, versions, and per-endpoint unauthenticated behaviour (401/403 vs open), including
  whether the specification declares the operation public.
- **Assessment** (unauthenticated, GET/introspection only; OWASP API Top 10 2023 mapping): documented auth not
  enforced (API2/API5), GraphQL introspection (API8), public spec / WSDL / Postman collection (API9), legacy
  version still reachable (API9), undocumented endpoints (API9), personal-data patterns in unauthenticated
  responses — counts only (API3), no rate-limit signalling (API4, indicator).
- **BOLA and business-logic testing are not performed**: they require authorised test accounts (spec §7.4).

### Product
- New scan profiles: **API Security Audit** and **Vulnerability Assessment** (active); Full Security Audit now
  includes software/CVE correlation and API discovery (still passive). Custom profiles can select software,
  API and Nuclei stages.
- Pages: Threat Intelligence → **Vulnerabilities** (your exposure, software inventory, CVE catalogue with
  filters and CVE detail), Attack Surface → **APIs** (inventory + endpoint drawer); finding detail shows
  classification, software evidence and the priority breakdown; Overview shows APIs, confirmed/potential
  vulnerabilities and **threat-intelligence highlights relevant to your assets** (KEV affecting you, new
  high/critical CVEs for your software).

## Database changes
`0004_vuln_api_intel`: global intelligence tables `intel_feeds`, `cves`, `cve_products`, `kev`, `epss`, `ghsa`,
`intel_product_sync` (public data, no tenant column); tenant tables `software`, `api_endpoints` (RLS);
`assets.kind` adds `api`, `assets.criticality`; `findings.cve_id`, `vuln_status`, `priority`,
`priority_factors`, `details`; `tenant_scan_settings.active_testing`; TEMP privilege for the EPSS bulk load.
`0005_api_spec_auth`: `api_endpoints.spec_requires_auth`.

## Security implications
- Active testing is opt-in per organization, restricted to verified scope, and limited to non-destructive
  template classes; every enablement is audited (`scan.settings_updated`).
- No secrets or personal data are persisted from scans: `.env` values, Nuclei extracted values, API response
  bodies and personal data are reduced to counts/names.
- Intelligence tables are global and writable by the application role (only the worker writes them); they
  contain public data only. A compromised app role could tamper with intelligence but not cross tenants.
- Outbound connections to NVD, CISA, EPSS and (optionally) GitHub are required for intelligence.

## Test results
- Backend: **78 passed** (12 new Phase 3 tests: version ranges, software identification and back-port hints, NVD
  /KEV/EPSS parsers, priority formula, correlation classification and fixed-verification, back-port and
  version-less handling, Nuclei mapping and secret suppression, active-testing gate, API discovery pipeline,
  tenant isolation of vulnerability views and criticality re-prioritisation, engine runner large-output and
  fatal-error regressions, software-removal regression).
- Engines: Nuclei and templates checksum-verified at build; all Nuclei flags verified; automatic scan
  confirmed against the local target (tech detected, 11 relevant templates, 1.7 s).
- End-to-end with **real intelligence**: KEV 1,808 · EPSS 414,463 · NVD 9,583 CVEs. Against the local target:
  nginx 1.27.3 → 2 potentially affected CVEs; FortiGate-like portal (no version) → 21 KEV FortiOS CVEs as
  needs-verification; 2 APIs, shadow endpoint, open documented-secured endpoint, GraphQL introspection;
  vulnerability profile refused (422) until active testing was enabled.

Defects found and fixed during verification: engine output larger than the pipe buffer stalled engines;
Nuclei fatal errors were indistinguishable from "no findings" (now surfaced); Nuclei automatic scan looked for
templates in the wrong directory; OpenSSH `8.2p1` parsed as `8.2p`; software identified by portals was marked
removed by profiles that do not check portals; public-by-specification endpoints were shown as open.

## Remaining limitations
- Vendor-specific advisories (beyond NVD/KEV/GHSA) are not ingested; vendor back-port databases (Debian/Ubuntu
  /RHEL trackers) are not consulted — such matches stay *needs verification*.
- NVD configurations with platform conditions (`AND`) are not flattened; affected products for CVEs NVD has
  not analysed yet cannot be correlated.
- Product catalogue covers 33 common internet-facing products; others are recorded only when NVD-mappable.
- Version-less products correlate only to KEV CVEs by design (to avoid thousands of speculative findings).
- Nuclei runs in automatic (technology-driven) mode; templates for undetected technologies do not run.
- API assessment is unauthenticated; authenticated API testing with test accounts is future work.
- On-demand *Resolve & Revalidate* per finding arrives in Phase 4 (today resolution happens on re-scan).

## Next phase
**Phase 4 — Universal validation engine:** validator registry for every rule (HTTP headers, cookies, CORS,
TLS, DNS/email, exposure paths, ports, UDP, API checks, CVE version and Nuclei template re-checks), targeted
*Resolve & Revalidate* with before/after evidence comparison, bulk and scheduled revalidation, SLA tracking
and remediation ownership.
