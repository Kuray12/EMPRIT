# UI/UX design system

Dark-first enterprise security console. Information over decoration. Tokens live in
`frontend/src/styles/app.css`; components never use raw colour values.

## Foundations

| Token | Dark | Light | Use |
| --- | --- | --- | --- |
| `--bg` | `#0B1118` | `#F3F6F9` | Page |
| `--surface` | `#111923` | `#FFFFFF` | Panels, sidebar |
| `--elevated` | `#17222E` | `#F7F9FB` | Menus, buttons |
| `--border` | `#263443` | `#DCE3EA` | 1px dividers |
| `--text` / `--text-2` / `--text-3` | `#EAF0F6` / `#93A4B5` / `#6F8193` | | Primary / secondary / tertiary text |
| `--accent` | `#35C8E8` | `#127D98` | Primary action, focus ring, active navigation |
| `--accent-muted` | `#1C829D` | | Secondary accent |

Semantic: critical `#E5484D` (restrained red), high `#F2843A`, medium `#E0B23D`, low `#4C8DF6`,
informational `#8A98A8`, success `#46A87A`. Severity colour is always paired with a text label.

**Typography:** Inter (variable) for UI, JetBrains Mono for identifiers, hashes, IPs and actions. Both are
self-hosted (no CDN — works offline and under a strict CSP). Base 14px, tabular numerals, page title 20px,
panel title 13px/600, table header 11px uppercase.

**Shape & depth:** radius 6px (panels) / 4px (controls), 1px borders, shadow only on overlays.

## Components

| Component | Notes |
| --- | --- |
| Shell | 248px sidebar (collapsible to 60px, persisted), sticky 52px top bar with tenant chip, theme toggle, user menu |
| Navigation | Sections Overview / Attack Surface / Threat Intelligence / Security Posture / Operations / Administration; items filtered by permission; undelivered modules carry a `P#` tag |
| Page header | Breadcrumbs, title (also sets document title), description, actions |
| Panel | Header with title, hint and actions; flush body for tables/metric grids |
| Metric grid | Hairline-separated tiles; every tile is a link to the filtered view |
| Data table | Sticky uppercase header, 13px rows, hover highlight, toolbar filters, footer pagination |
| Badge | Dot + label; tones success / warning / danger / accent / neutral |
| Drawer | Right-side detail view for users and audit events |
| Modal | Dialog with Escape/backdrop close; used for creation and re-authentication |
| Empty state | Icon, title, explanation of *why* there is no data and when there will be |
| Loader | Pulsing EMPRIT emblem — no generic spinner |

## Rules

- No fabricated numbers: when data does not exist yet, panels explain why (e.g. Rating shows **N/A** with
  coverage 0%).
- No decorative gradients, glassmorphism, neon, emoji or fake terminals inside the application. The only
  gradient is a faint radial tint on the sign-in brand panel.
- Focus visible on every interactive element (2px accent outline); `prefers-reduced-motion` disables
  animation; icon-only buttons have `aria-label`; forms use visible labels with errors next to fields.
- Desktop-first; grid collapses to single column under 1180px; auth screens drop the brand panel under 900px.

## Revision 2 (2026-11-30) — applied from ui-ux-pro-max guidance

- **Style:** Swiss/minimal. Sections are separated by hairlines and small uppercase headings instead of
  bordered cards; hierarchy comes from size, spacing and contrast (`visual-hierarchy`), not colour.
- **Navigation:** 9 sidebar groups (Overview, Attack Surface, Findings, Threat Intelligence, Security Posture,
  Scans, Reports, Audit Log, Administration) replace 23 flat items. Modules inside a group are page tabs
  (`nav-hierarchy`, `avoid-mixed-patterns`). Groups with no delivered module are shown in muted text; no
  phase tags. Breadcrumbs removed (depth is two levels).
- **Overview:** rating as typography + grade scale + weighted coverage meter (no dial); access stats as a
  single row; sections without data consolidated into one "Awaiting data" list instead of five empty cards.
- **Sign-in:** centred, emblem + wordmark + tagline as live text, bordered form panel, password visibility
  toggle (WCAG 2.2 accessible authentication: paste and password managers allowed), neutral disabled
  button, build version footer. Group definitions live in `frontend/src/components/Shell.tsx` (`NAV_GROUPS`).
