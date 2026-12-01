# Phase 4 — Universal validation engine: delivery report

**Date:** 2026-11-30 · **Version:** 0.4.0 · **Migration head:** `0006_validation_engine`

## What was implemented (spec §14)

DISCOVERY → AUDIT → FINDING → REMEDIATION → **REVALIDATION → VERIFIED RESOLUTION**

- **Validator registry** (`app/revalidation/registry.py`): 36 validators covering every catalogue rule (54 rules)
  plus `cve.version` (correlated CVEs) and `nuclei.template` (template findings). A test fails if a rule names
  a validator that is not registered.
- **Resolve & Revalidate**: per finding (any role with `tenant.findings.revalidate`, including Security
  Analysts) and in bulk (up to 200, one organization). Only the targeted check for that finding's location
  runs — not a scan. Examples:
  - security headers, cookies (values never stored), CORS (one request with an untrusted Origin), TRACE,
    HTTPS redirect, directory listing, public buckets;
  - TLS certificate and legacy protocols (fresh handshake);
  - SPF / DMARC / CAA / DNSSEC, dangling CNAME, domain expiry (RDAP);
  - exposed files such as `.env` / `.git` (accessibility and markers only; contents are never stored);
  - TCP ports (refused = fixed; silence counts as *filtered* only when the host is demonstrably reachable on
    another port, otherwise inconclusive); UDP DNS/NTP/SNMP (ICMP port-unreachable = positive evidence);
  - API checks (re-discovery, or a direct request to the affected endpoint when the API is no longer
    discoverable); GraphQL introspection (one introspection query);
  - CVE: version re-fingerprint and re-evaluation of the CVE's affected ranges, back-ports considered;
  - Nuclei: the same template against the same URL — only when active testing is enabled.
  - New rule **Subresource Integrity** (`http.sri_missing`): detection plus a validator that downloads each
    cross-origin script/stylesheet (public addresses only) and checks the integrity hash really matches.
- **Strict outcomes**: `fixed` (check completed, issue absent) is the only outcome that resolves.
  `present` returns the finding to its working status (or **reopens** a resolved one). Timeouts,
  unreachable endpoints, hidden versions, out-of-scope addresses, disabled active testing and crashing
  validators are **inconclusive → Unable to verify**. Hiding a version string is explicitly not accepted as
  remediation.
- **Evidence comparison**: every validation keeps the evidence that produced the finding and the fresh
  evidence, with a field-level before/after diff and SHA-256.
- **Regression detection**: daily (03:10) re-checks of findings resolved within the regression window
  (default 7 days) and of *Unable to verify* findings; a returning issue reopens the finding with a
  `regressed` event. Scans keep reopening regressions as before.
- **Dedicated validator worker** (`validator` service, scanner image) so revalidation answers in seconds
  even while long scans run. Queue uses `FOR UPDATE SKIP LOCKED`; stale runs are re-queued.
- **Remediation management**: SLA policy per organization (critical 7 / high 30 / medium 90 / low 180 days;
  CISA KEV 14 days when shorter; editable by Company Administrators, optional re-dating of open findings),
  due dates on every new finding, owner (user of the organization) and team, overdue / due-soon /
  unassigned / *assigned to me* / validating / unable-to-verify views, resolved-within-SLA and mean time to
  remediate (30 days), bulk revalidation.
- **UI**: *Resolve & Revalidate* on the finding page with live progress, validation history with diff,
  remediation panel (owner, team, due, SLA state), Findings list shows SLA and validation state,
  Findings → **Remediation** page.

## Database changes (`0006_validation_engine`)
`validations` (RLS; trigger, validator, outcome, previous/resulting status, before/after evidence,
comparison), `tenant_remediation_settings` (RLS; SLA days, KEV days, regression window), `findings.due_at`,
`owner_user_id`, `owner_team`, `last_validated_at`. Existing findings received due dates from the default
policy.

## Security implications
- Validators contact only addresses inside verified scope (or addresses discovered from in-scope hosts) and
  honour the organization's HTTP rate limit; the SSRF rules of the scanner apply unchanged.
- The SRI validator downloads third-party files referenced by the page (public addresses only, 2 MB cap).
- Nuclei revalidation is active testing and stays gated by the organization's opt-in.
- New audit events: `finding.revalidation_requested`, `finding.bulk_revalidation_requested`,
  `finding.owner_changed`, `remediation.settings_updated`. Owner assignment and SLA policy require
  `tenant.findings.manage` (Company Administrator); analysts can revalidate but not reassign.

## Test results
- Backend: **89 passed** (11 new: registry coverage, fixed-with-evidence and comparison, inconclusive and
  crashing validators never resolve, still-present returns to working status, scheduled regression reopens,
  triage decisions not revalidated and bulk bound to one tenant, ownership/SLA/remediation view and RBAC,
  SLA policy and due dates on new findings, port validator positive-evidence rule, SRI parsing and hash
  verification, location parsing).
- End-to-end against the local test target with real validators (50 findings):
  1. nothing changed → 28 *still present*, 22 *unable to verify*, **0 fixed**;
  2. target hardened (headers, cookies, CORS, redirect, `.env`/`.git`, database port, portal, API auth,
     GraphQL) → **19 verified fixed** with before/after evidence, certificate issues still present, nginx CVE
     *unable to verify* after the version was hidden, version-less FortiOS CVEs *unable to verify*; 50
     validations finished in ~16 s;
  3. weak configuration restored → next-day regression check **reopened all 19**.

Defects found and fixed during verification: package name clashed with the existing input-validation module
(renamed to `app/revalidation`); API findings became inconclusive once the specification was removed (direct
endpoint fallback added); internal fields appeared in the evidence diff; unclear messages for version-less
products and moved addresses.

## Remaining limitations
- Host-wide API checks (shadow endpoints, rate-limit signalling, legacy versions, personal data) need the API
  to be rediscoverable; when it disappears they stay *unable to verify* until the next scan.
- Service assets on an address that left scope keep their findings open until a scan re-attributes them;
  the validator refuses to contact the old address (by design).
- SLA notifications (email/webhook on overdue) arrive with the notification module (Phase 7); remediation
  tickets in Jira/ServiceNow with integrations.
- Validation runs are not yet cancellable from the UI (they finish in seconds).

## Next phase
**Phase 5 — Threat intelligence:** ransomware intelligence, brand monitoring (look-alike / typosquatting
domains), phishing analyzer and cyber news relevant to the organization's assets.
