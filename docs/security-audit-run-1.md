# Security audit run-1 — findings and remediation

**Audit:** 2026-12-01, full source audit with bounded local reproduction (cloudflare-security-audit, `standard` profile).
The full report with evidence and reproductions is kept privately by the maintainers, outside the repository.
**Result:** 23 confirmed (9 medium, 14 low), 3 needs-validation, no critical or high.
**Remediation:** 2026-12-01. Every fix has a regression test in `backend/tests/test_pentest_fixes.py`, which runs in
`scripts/security-check.sh`.

| ID | Sev | Finding | Status | Fix |
|---|---|---|---|---|
| F01 | medium | Validator SRI re-fetch re-resolved DNS (rebinding SSRF) | Fixed | `revalidation/registry.py` `_hash_large` connects to the validated IP only (Host/SNI = name), 2 MB and 30 s caps |
| F02 | medium | Nuclei revalidation marked unreachable/timed-out targets "fixed" | Fixed | Target must answer a pinned probe first; `tools.run(strict_timeout=True)` raises `EngineTimedOut` → inconclusive |
| F03 | medium | Nuclei revalidation skipped the in-scope IP guard | Fixed | `_need(host, ip, port)`; nuclei runs with `-lna` (no local/private networks) |
| F04 | medium | One organization's queued scans blocked all others | Fixed | `scanning/control.py` excludes ineligible organizations in SQL and keeps paging; max 10 queued scans per organization; schedules do not pile up |
| F05 | medium | Port/UDP/banner probing of any public IP a verified domain resolves to | **Accepted risk** | Product owner decision (2026-12-01): domain-verified organizations keep address-level scanning of resolved IPs. Private, loopback and link-local addresses stay excluded. |
| F06 | medium | Engines re-resolved hostnames after the public-IP check | Fixed (defence) | nuclei `-lna`, httpx `-e private-ips` (omitted only when private scanning is explicitly allowed in development/test) |
| F07 | medium | A NUL byte in target content failed every scan of the organization | Fixed | `db.py` strips U+0000 from every string/JSON value before flush; title extraction is linear |
| F08 | medium | API keys kept working after organization suspension | Fixed | `auth/deps.py` rejects keys of non-active organizations |
| F09 | medium | OpenAPI path (`@host:port/...`) overrode IP pinning | Fixed | `checks._ip_url` accepts only absolute paths and verifies the authority is the pinned IP |
| F10 | low | Stale enrolment session could replace a confirmed TOTP | Fixed | enroll/start refuses (and revokes the session) when a factor is confirmed; confirming revokes all other pre-MFA sessions |
| F11 | low | Analyst could mark brand findings false positive | Fixed | Dismissing a look-alike with an open finding requires `tenant.findings.manage`; the mirror is audited as `finding.status_changed` |
| F12 | low | Users/activation links issued without step-up | Fixed | `create_user` and `resend_invitation` require re-authentication within 10 minutes |
| F13 | low | CSS injection via report branding into signed PDFs | Fixed | `css_string` escaping for all CSS-string interpolations; branding text rejects control characters and backslashes |
| F14 | low | Deleting an organization did not stop its running scan | Fixed | Deletion sets `cancel_requested`; a missing scan row reads as cancelled; the runner survives a failed scan |
| F15 | low | DNS failure (SERVFAIL/timeout) treated as NXDOMAIN | Fixed | `brand.registered()` raises `DnsUnavailable`; validator → inconclusive; monitor never marks taken-down on failure |
| F16 | low | Quadratic regexes on attacker pages froze an API worker | Fixed | Linear tag isolation and single-pass attribute parsing (phishing and brand page analysis) |
| F17 | low | Ransomware matcher widened domains to a public suffix | Fixed | Matches verified domains (and their subdomains) only; brand "own" set no longer widened |
| F18 | low | Slow webhook receiver stalled the shared delivery batch | Fixed | 15 s total deadline per delivery, sent outside DB transactions, batch of 10 within the 5-minute lease |
| F19 | low | Crashing validation left "running" and requeued forever | Fixed | Any post-claim failure ends inconclusive; a run that stalls twice is stopped |
| F20 | low | Slack/Teams webhook URLs in the tenant audit log | Fixed | Audit stores host + SHA-256 fingerprint only. Rotate webhook URLs created before this fix (audit rows are immutable). |
| F21 | low | `reports:download` key could create/delete templates | Fixed | New `tenant.reports.download` permission (list/read/download only) mapped to the scope |
| F22 | low | Version correlation resolved Nuclei-confirmed CVEs | Fixed | Version-only pass never resolves a confirmed/nuclei finding; stronger evidence carries `source_engine` |
| F23 | low | Readiness block bypassed with `%0A` | Fixed | nginx prefix block (`^~`) and the API returns 404 for any control character in the path |
| NV01 | — | Phishing analyzer had no total deadline | Mitigated | `checks.fetch` total deadline (3× per-operation timeout); SPF lookups capped at 10 per RFC 7208 |
| NV02 | — | Background jobs continued for suspended organizations | Fixed | Scan claim/schedules, report schedules and webhook/email fan-out skip non-active organizations |
| NV03 | — | Engine updates trusted the release's own checksum | Mitigated | Engines run without platform secrets in their environment; a version's digest is pinned on first install (changed assets refused); decompressed size bounded. Upstream signature verification is not yet available. |

## Operator actions
- Rotate Slack/Teams webhook URLs that were configured before this release (F20).
- Keep engine update policy on *check* or *manual* unless a signed release channel is available (NV03).
