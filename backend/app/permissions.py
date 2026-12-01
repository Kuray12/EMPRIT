"""Role -> permission matrix. Enforced on the backend; the frontend only uses it to hide
navigation it would be denied anyway. Keep docs/rbac-matrix.md in sync."""
from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    SUPERADMIN = "superadmin"
    COMPANY_ADMIN = "company_admin"
    SECURITY_ANALYST = "security_analyst"


class P(StrEnum):
    # platform (superadmin only)
    TENANTS_MANAGE = "platform.tenants.manage"
    PLATFORM_SETTINGS = "platform.settings.manage"
    PLATFORM_ENGINES = "platform.engines.manage"
    PLATFORM_UPDATES = "platform.updates.manage"
    PLATFORM_AUDIT = "platform.audit.read"
    PLATFORM_HEALTH = "platform.health.read"
    INTEL_MANAGE = "platform.intel.manage"
    # tenant administration
    USERS_READ = "tenant.users.read"
    USERS_MANAGE = "tenant.users.manage"
    ORG_READ = "tenant.org.read"
    ORG_MANAGE = "tenant.org.manage"
    SCOPE_MANAGE = "tenant.scope.manage"
    SCHEDULES_MANAGE = "tenant.scans.schedule"
    INTEGRATIONS_MANAGE = "tenant.integrations.manage"
    NOTIFICATIONS_MANAGE = "tenant.notifications.manage"
    AUDIT_READ = "tenant.audit.read"
    # security operations
    OVERVIEW_READ = "tenant.overview.read"
    ASSETS_READ = "tenant.assets.read"
    SCANS_RUN = "tenant.scans.run"
    FINDINGS_READ = "tenant.findings.read"
    FINDINGS_MANAGE = "tenant.findings.manage"
    FINDINGS_REVALIDATE = "tenant.findings.revalidate"
    FINDINGS_NOTE = "tenant.findings.note"
    INTEL_READ = "tenant.intel.read"
    PHISHING_ANALYZE = "tenant.phishing.analyze"
    RATING_READ = "tenant.rating.read"
    REPORTS_GENERATE = "tenant.reports.generate"
    REPORTS_DOWNLOAD = "tenant.reports.download"   # list/read/download generated reports only (API-key scope)


# Organization profile, user management, integrations and notifications are administered by
# Superadmins only (product decision, deviates from the original role description; see docs/rbac-matrix.md).
_ANALYST = {
    P.OVERVIEW_READ, P.ASSETS_READ, P.SCANS_RUN, P.FINDINGS_READ, P.FINDINGS_REVALIDATE,
    P.FINDINGS_NOTE, P.INTEL_READ, P.PHISHING_ANALYZE, P.RATING_READ, P.REPORTS_GENERATE, P.REPORTS_DOWNLOAD,
}

_COMPANY_ADMIN = _ANALYST | {
    P.SCOPE_MANAGE, P.SCHEDULES_MANAGE, P.AUDIT_READ, P.FINDINGS_MANAGE,
}

ROLE_PERMISSIONS: dict[Role, frozenset[P]] = {
    Role.SUPERADMIN: frozenset(P),
    Role.COMPANY_ADMIN: frozenset(_COMPANY_ADMIN),
    Role.SECURITY_ANALYST: frozenset(_ANALYST),
}


def has_permission(role: str, perm: P) -> bool:
    try:
        return perm in ROLE_PERMISSIONS[Role(role)]
    except ValueError:
        return False


def permissions_for(role: str) -> list[str]:
    try:
        return sorted(p.value for p in ROLE_PERMISSIONS[Role(role)])
    except ValueError:
        return []
