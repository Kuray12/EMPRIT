"""Product module registry - the single source of truth for which modules are delivered.

A module marked ``planned`` is shown as unavailable in the UI. Nothing here is a statistic;
it describes what the installation can and cannot do yet, so the interface never presents a
mockup as a working security engine."""
from __future__ import annotations

from .permissions import P

AVAILABLE, PLANNED = "available", "planned"

MODULES: list[dict] = [
    # section, key, name, status, phase, permission, contributes to rating (weight %)
    {"section": "Overview", "key": "overview", "name": "Security Overview", "status": AVAILABLE, "phase": 1, "permission": P.OVERVIEW_READ},
    {"section": "Attack Surface", "key": "assets", "name": "Asset Inventory", "status": AVAILABLE, "phase": 2, "permission": P.ASSETS_READ},
    {"section": "Attack Surface", "key": "scope", "name": "Scope & Authorization", "status": AVAILABLE, "phase": 2, "permission": P.ASSETS_READ},
    {"section": "Attack Surface", "key": "asm", "name": "Attack Surface Management", "status": AVAILABLE, "phase": 2, "permission": P.ASSETS_READ, "rating_weight": 25},
    {"section": "Attack Surface", "key": "api-security", "name": "API Security", "status": AVAILABLE, "phase": 3, "permission": P.ASSETS_READ, "rating_weight": 15},
    {"section": "Attack Surface", "key": "dns-tls", "name": "DNS & TLS Intelligence", "status": AVAILABLE, "phase": 2, "permission": P.ASSETS_READ, "rating_weight": 10},
    {"section": "Attack Surface", "key": "findings", "name": "Security Findings", "status": AVAILABLE, "phase": 2, "permission": P.FINDINGS_READ},
    {"section": "Threat Intelligence", "key": "vulnerability-intel", "name": "Vulnerability Intelligence", "status": AVAILABLE, "phase": 3, "permission": P.INTEL_READ, "rating_weight": 25},
    {"section": "Threat Intelligence", "key": "ransomware", "name": "Ransomware Intelligence", "status": AVAILABLE, "phase": 5, "permission": P.INTEL_READ, "rating_weight": 10},
    {"section": "Threat Intelligence", "key": "brand", "name": "Brand Monitoring", "status": AVAILABLE, "phase": 5, "permission": P.INTEL_READ, "rating_weight": 10},
    {"section": "Threat Intelligence", "key": "phishing", "name": "Phishing Analyzer", "status": AVAILABLE, "phase": 5, "permission": P.INTEL_READ},
    {"section": "Threat Intelligence", "key": "news", "name": "Cyber News", "status": AVAILABLE, "phase": 5, "permission": P.INTEL_READ},
    {"section": "Security Posture", "key": "rating", "name": "Security Rating", "status": AVAILABLE, "phase": 6, "permission": P.RATING_READ},
    {"section": "Security Posture", "key": "improvement-plan", "name": "Security Improvement Plan", "status": AVAILABLE, "phase": 6, "permission": P.RATING_READ},
    {"section": "Findings", "key": "remediation", "name": "Remediation Management", "status": AVAILABLE, "phase": 4, "permission": P.FINDINGS_READ},
    {"section": "Operations", "key": "scans", "name": "Scan Management", "status": AVAILABLE, "phase": 2, "permission": P.SCANS_RUN},
    {"section": "Operations", "key": "reports", "name": "Report Generation", "status": AVAILABLE, "phase": 7, "permission": P.REPORTS_GENERATE},
    {"section": "Operations", "key": "audit", "name": "Audit & Activity Logs", "status": AVAILABLE, "phase": 1, "permission": P.AUDIT_READ},
    {"section": "Administration", "key": "users", "name": "User Management", "status": AVAILABLE, "phase": 1, "permission": P.USERS_READ},
    {"section": "Administration", "key": "organization", "name": "Organization Management", "status": AVAILABLE, "phase": 1, "permission": P.TENANTS_MANAGE},
    {"section": "Administration", "key": "integrations", "name": "Integrations", "status": AVAILABLE, "phase": 7, "permission": P.INTEGRATIONS_MANAGE},
    {"section": "Administration", "key": "engines", "name": "Engine Management", "status": AVAILABLE, "phase": 7, "permission": P.PLATFORM_ENGINES},
    {"section": "Administration", "key": "updates", "name": "Update Manager", "status": AVAILABLE, "phase": 7, "permission": P.PLATFORM_UPDATES},
    {"section": "Administration", "key": "settings", "name": "Platform Settings", "status": AVAILABLE, "phase": 7, "permission": P.PLATFORM_SETTINGS},
]

# Security Hygiene (5%) is derived from findings across modules once Phase 2 delivers them.
RATING_COMPONENTS = [m for m in MODULES if m.get("rating_weight")] + [
    {"key": "hygiene", "name": "Security Hygiene", "status": AVAILABLE, "phase": 6, "rating_weight": 5}
]


def public(module: dict) -> dict:
    out = {k: v for k, v in module.items() if k != "permission"}
    if "permission" in module:
        out["permission"] = module["permission"].value
    return out
