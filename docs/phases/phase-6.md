# Phase 6 — Security posture: rating, gap analysis, improvement plan

**Date:** 2026-12-01 · **Version:** 0.6.0 · **Migration head:** `0008_security_posture`

## What was implemented

### Security Rating Engine (spec §6.A, §6.C, §7.15, §15)
- **Modules and default weights** (configurable by a Superadmin, applied to every organization, audited):
  Attack Surface 25, Vulnerability Intelligence 25, API Security 15, DNS/TLS/Email 10, Brand & Phishing 10,
  Ransomware Readiness 10, Security Hygiene 5.
- **Module score**: 100 × Π(1 − pₖ/100) over the module's open risks sorted by size, the k-th damped by 0.85ᵏ.
  Penalty = severity (critical 35, high 18, medium 7, low 2) × confidence (confirmed 1, firm 0.9, tentative 0.6)
  × evidence for CVEs (confirmed 1, potentially affected 0.8, needs verification 0.35) × 1.3 for CISA KEV
  (max 45) × 0.75 for accepted risk (accepting is not fixing). False positives are excluded. Points lost are
  computed per finding in order, so the contributions add up exactly to 100 − module score.
- **Ransomware readiness** penalises leak-site claims, exposed remote access / admin portals and CVEs that CISA
  KEV marks as used in ransomware campaigns. Sector or country targeting is never penalised.
- **Security hygiene**: remediation SLA breaches, critical/high findings without an owner, findings that could not
  be verified, regressions.
- **Coverage**: derived from completed scans in the last 30 days whose profile includes the module's stages,
  as a share of verified targets (ASM, DNS/TLS, API, software/CVE), brand monitoring in the last 8 days,
  ransomware intelligence in the last 7 days. Modules without current data are **N/A** and get no points.
- **Overall** = coverage-weighted mean of assessed modules, **capped** at 100 − (100 − coverage %) × 0.5; no
  score below 40 % coverage. **Confidence** high / medium / low from coverage and data freshness. Grades A–F
  as specified.
- **Only validated outcomes improve the rating**: a finding stops counting when it is resolved, which requires
  fresh passing evidence (scan re-check or Resolve & Revalidate).
- **Snapshots and explanations**: recalculated after every completed scan, validation and triage change, every
  15 minutes, and on demand. A snapshot is stored when anything changed (and daily for the trend) with the
  reasons against the previous one: new issue, verified fixed, reopened, risk changed (evidence / triage),
  marked false positive, coverage change, cap, weight change — each with its approximate effect on the score.
- **Views**: dashboard card (score, grade, previous score, movement, coverage, confidence, calculation time,
  reasons, module scores with drill-down to the module's findings), Security Rating page (trend for
  7 / 30 / 90 days or a custom period, change history, risk by severity, per-module breakdown down to each
  finding's points, method statement), weights editor for Superadmins.

### Gap analysis and Improvement Plan (spec §6.H, §16)
- Gaps from open risk are grouped into **one remediation action per issue** (per product for CVEs, per rule for
  configuration issues, per type for brand and ransomware), plus **coverage gaps** (module N/A, stale or
  partial).
- Every recommendation: ID (REC-…), issue, affected module, current risk, priority and horizon
  (0–7 critical incl. KEV and leak-site claims, 8–30 high, 31–60 hardening, 61–90 hygiene), business impact,
  remediation steps, estimated effort, responsible team (suggested, editable), validation procedure,
  progress, **estimated rating impact as a simulation** (the rating recalculated as if the action were
  completed and validated; labelled as not guaranteed).
- **Progress only moves through validation**: share of the linked findings verified as fixed; a recommendation
  is done when every linked finding is resolved (or the coverage gap is closed) and reopens if the issue
  returns. "Revalidate all findings" queues Resolve & Revalidate for the recommendation.
- Dashboard section H: progress (90 days), open and overdue actions, highest-priority actions, estimated
  opportunity, critical gaps. Findings list gained a `module` filter for drill-down.

## Database changes (`0008_security_posture`)
`rating_config` (singleton weights), `rating_snapshots` (RLS; score, grade, raw score, cap, coverage, confidence,
modules, contributions, reasons, breakdown, weights), `improvement_items` (RLS; recommendation with horizon,
status, linked findings, details, owner team, simulated impact, due date).

## Security implications
- Weights are platform-wide and only Superadmins can change them (`platform.settings.manage`); the change is
  audited and appears as a reason in every organization's next snapshot.
- Owner-team changes (`improvement.owner_changed`) and bulk revalidation (`improvement.revalidation_requested`)
  are audited. Ratings and plans are tenant data under RLS.

## Test results
- Backend: **108 passed** (6 new: full coverage = 100 and partial coverage capped / N/A / insufficient;
  explainable penalties summing exactly to the score loss, evidence and KEV weighting, accepted risk still
  counted, false positives excluded; ransomware readiness and hygiene factors; snapshot reasons for new issue,
  verified fix and reopen with plan progress, completion and reopening, history and dashboard;
  RBAC / tenant isolation / weights administration / recommendation revalidation; findings module filter).
- Live: the deliberately weak test organization scores **58 (F)** with 100 % coverage and high confidence;
  the top recommendation "Patch or verify Fortinet FortiOS (21 CVEs)" simulates +13.1 and the exposed `.env`
  files +4.2.

Defects found and fixed during verification: `window` is a reserved word in PostgreSQL (column renamed);
simulated impacts were computed from rounded scores; CVE findings were counted as separate locations;
JSONB reordered module keys; a single-snapshot trend drew no visible point.

## Remaining limitations
- Weights are platform-wide; per-organization weighting is not offered.
- Effort estimates are category heuristics; responsible teams are suggestions until assigned.
- The trend shows recalculation points; there is no industry benchmark (no external peer data is used).
- Ratings are not yet exported as reports (Phase 7).

## Next phase
**Phase 7 — Reports, engine & update management, integrations.**
