# Phase 5 — Threat intelligence: delivery report

**Date:** 2026-12-01 · **Version:** 0.5.0 · **Migration head:** `0007_threat_intel`

## What was implemented

### Ransomware intelligence (spec §9)
- **Sources**: ransomware.live public API (431 groups, leak-site claims; 12 months of history loaded once, then
  hourly) and MITRE ATT&CK Enterprise (groups, software, techniques; weekly). Requests to ransomware.live are
  paced and honour HTTP 429 / Retry-After.
- **Group profiles**: aliases, description, first seen, claims per month, sectors and countries targeted,
  tools observed, ATT&CK mapping with techniques and tactics, recent claims with source attribution. Groups are
  linked to ATT&CK only when the ATT&CK object is itself described as ransomware (prevents linking a ransomware
  brand to an unrelated espionage group with the same name); 38 groups mapped.
- **Correlation with the organization**: sector (from the threat profile or derived from the organization's
  industry) and countries → most active groups, monthly trend vs. all claims; the organization's own exposure
  commonly used for initial access (exposed remote access / admin portals from its findings, CVE findings that
  CISA KEV marks as used in ransomware campaigns).
- **Leak-site claims naming the organization** (matched by verified domain, or exact normalised name) become a
  critical finding *to verify* (`ransomware.leak_site_claim`, confidence firm for domain / tentative for name)
  with incident-response guidance. Every view states that sector/country activity is context and that a claim
  is not proof of compromise. Onion links and leak-site screenshots are never stored.

### Brand monitoring (spec §7.11, §10)
- **Candidates**: permutations of each brand label (omission, repetition, transposition, keyboard replacement,
  homoglyph, hyphenation, vowel swap, brand+keyword such as `-login`/`-secure`, TLD swap) across 16 TLDs incl.
  `.id`/`.co.id`; Certificate Transparency (crt.sh) names containing the brand (last 90 days); OpenPhish hosts
  containing the brand. Brand labels come from verified scope domains plus optional keywords.
- **Enrichment** (passive): DNS A/AAAA/MX/NS, RDAP registration date / registrar / abuse contact, one homepage
  request (public addresses only, no JavaScript): status, redirect target, title (charset-aware), password field,
  brand mention, parked page.
- **Explainable risk** (high/medium/low/info) as a list of scored factors; redirects to the organization's own
  domain lower the risk (defensive registrations).
- **Case tracking**: status (new → investigating → take-down requested → taken down / benign / false positive),
  notes, timeline, take-down recommendation (registrar abuse contact, hosting provider, Safe Browsing /
  SmartScreen, BSSN/ID-SIRTII, mail-gateway blocking, UDRP). High/medium look-alikes create findings
  (`brand.lookalike_domain`); NXDOMAIN on a later run is positive evidence → domain marked taken down and the
  finding verified-resolved. Runs daily and on demand ("Run now", rate-limited).

### Phishing analyzer (spec §11)
- **URL / domain**: URL structure (IP literal, `@`, punycode, depth, abused TLDs, shorteners, lure words with
  brand), redirect chain (≤ 8 hops, public addresses and web ports only, no JavaScript), domain age (RDAP),
  DNS, certificate (issuer, age, trust), page analysis (password form, form posting to another domain,
  credential form branded as another company, client-side redirects), suspicious JavaScript indicators
  (Telegram/Discord exfiltration, eval(atob), large base64, key capture, IP lookups, anti-debugging),
  reputation (OpenPhish), shared hosting platforms (workers.dev, pages.dev, github.io…: platform age is not a
  trust signal), brand impersonation of the organization and 40 commonly impersonated brands incl. Indonesian
  banks and wallets (homoglyph-aware: `paypa1-secure` → PayPal, while `danamon` is not "dana").
- **Email headers**: From / display name / Reply-To / Return-Path, Received chain and originating IP,
  receiver's SPF/DKIM/DMARC results, live SPF evaluation of the originating IP, DMARC policy, DKIM domain
  alignment (signatures are not verifiable without the body — stated), display-name spoofing, look-alike sender
  domains. Raw headers are parsed in memory and not stored.
- **Verdicts**: malicious, suspicious, potentially malicious, benign, inconclusive, each with confidence, score and
  the list of evidence (positive and trust signals). *Malicious* requires a strong indicator; *benign* requires
  a completed analysis with trust signals; otherwise the verdict stays modest. Rate-limited (30/hour/user).
  New permission `tenant.phishing.analyze` (analysts and administrators).

### Cyber news (spec §12)
- Seven public sources: BleepingComputer, The Hacker News, SecurityWeek, Krebs on Security, The Record,
  Dark Reading, CISA advisories (every 30 minutes; XML parsed with defusedxml).
- De-duplication by URL and by title similarity across sources ("also reported by"); source attribution and
  original headline kept; categories (vulnerability, exploit, ransomware, data breach, threat actor, advisory,
  vendor update, malware), related CVEs, threat actors (ransomware groups, ATT&CK groups; ordinary-word names
  require context such as "… ransomware"), technologies, impact score.
- **Relevance to the organization**: CVEs affecting its assets, technologies in its software inventory,
  ransomware groups active in its sector — with the reason shown. Search, filters, personal bookmarks.

### Overview
Threat-intelligence highlights now include ransomware activity in the organization's sector, leak-site claims
naming it, open brand-impersonation alerts, flagged phishing analyses and the most relevant news of the week.

## Database changes (`0007_threat_intel`)
Global public data: `rw_groups`, `rw_victims`, `attack_groups`, `attack_techniques`, `news_items`, `phish_feed`
(+ four `intel_feeds` rows). Tenant data with RLS: `tenant_threat_profile`, `brand_domains`,
`brand_domain_events`, `phish_analyses`; `news_bookmarks` (per user, tenant-scoped RLS).

## Security implications
- The phishing analyzer and brand enrichment contact third-party hosts by design. Both are limited to public
  addresses (the scanner's address rules), web ports, bounded redirects and response sizes, and never execute
  JavaScript or render pages; screenshots are intentionally not taken.
- Leak-site data is aggregated by ransomware.live; EMPRIT stores the claim metadata and the ransomware.live
  attribution link only (no onion URLs, no screenshots, no stolen data).
- New audit events: `threat.profile_updated`, `brand.status_changed`, `brand.note_added`,
  `brand.run_requested`, `phishing.analyzed`.

## Test results
- Backend: **102 passed** (13 new: ransomware parsers (no onion/screenshot storage), ATT&CK parsing and
  ransomware-only linking, news parsing / classification / cross-source de-duplication, XML entity-expansion
  rejection, look-alike generation / similarity / explainable scoring, brand findings with take-down advice,
  analyst workflow and NXDOMAIN resolution, leak-site claims as findings to verify with sector context and tenant
  isolation, verdict rules, page indicators (credential impersonation, Telegram exfiltration, eval/atob), email
  header analysis and raw-header non-storage, personal bookmarks and inventory-based relevance, brand and claim
  validators, homoglyph impersonation without false positives, shared-platform handling).
- Live verification: 10,512 leak-site claims (12 months), 431 groups, 1,020 ATT&CK objects, 300 OpenPhish URLs,
  166 news stories from 7 sources. Brand monitoring for the brand "emprit": 1,277 look-alike names checked,
  21 registered, none suspicious. Phishing analyzer: a live OpenPhish URL → *malicious* (high), cisa.gov →
  *benign* (medium), a spoofed "PayPal" message from `paypa1-secure.com` → *malicious* (high).

Defects found and fixed during verification: ransomware.live rate limiting (pacing + 429 back-off, progress
kept per month); ATT&CK linking matched unrelated groups (now ransomware-described objects only, stricter name
normalisation); news actor false positives from ordinary words ("payload", "quantum"); page titles in non-UTF-8
charsets; shared hosting platforms gave a misleading "old domain" trust signal; a valid certificate counted as
trust; homoglyph sender domains were not recognised; over-broad news categories; CISA items not labelled as
advisories.

## Remaining limitations
- ransomware.live's free API is rate-limited and its terms should be reviewed by the operator for commercial
  use (see docs/third-party.md); the module degrades to the last synchronised data.
- No page screenshots (safety choice); no reputation services requiring API keys (Safe Browsing, VirusTotal,
  URLhaus now needs a key).
- DKIM signatures cannot be verified from headers alone; SPF evaluation supports the common mechanisms
  (ip4/ip6/a/mx/include/redirect/all), not macros or `exists`/`ptr`.
- Brand monitoring checks permutations of the brand label; typos inside multi-word brands and non-Latin
  homoglyph domains are covered only partly (punycode is flagged in the analyzer).
- News relevance uses keyword matching; vendor advisories beyond CISA are reached through the news sources.
- Ransomware "associated indicators" (IOCs) are not ingested from the free API.

## Next phase
**Phase 6 — Security rating, gap analysis and improvement plan.**
