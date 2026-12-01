"""Explainable vulnerability prioritisation (spec 8: CVSS, EPSS, KEV, exploit availability, exposure,
asset criticality / business impact). Every component is stored so the UI can show why."""
from __future__ import annotations

CRITICALITY_ADJ = {"low": -5, "medium": 0, "high": 5, "critical": 10}
STATUS_ADJ = {"confirmed_vulnerable": 0, "potentially_affected": -5, "needs_verification": -12, "fixed_verified": -100, "not_affected": -100}


def compute(*, cvss: float | None, epss_percentile: float | None, kev: bool, exploit_reference: bool,
            internet_facing: bool, criticality: str, vuln_status: str) -> tuple[int, dict]:
    factors = {
        "cvss": round((cvss if cvss is not None else 5.0) * 4.5, 1),           # up to 45
        "epss": round((epss_percentile or 0.0) * 20, 1),                       # up to 20
        "kev": 20 if kev else 0,
        "public_exploit": 5 if exploit_reference and not kev else 0,
        "internet_exposure": 10 if internet_facing else 0,
        "asset_criticality": CRITICALITY_ADJ.get(criticality, 0),
        "evidence_strength": STATUS_ADJ.get(vuln_status, 0),
    }
    score = max(0, min(100, round(sum(factors.values()))))
    factors["inputs"] = {"cvss": cvss, "epss_percentile": epss_percentile, "kev": kev, "criticality": criticality,
                         "vuln_status": vuln_status, "cvss_assumed": cvss is None}
    return score, factors


def severity_from_cvss(sev: str | None, score: float | None, kev: bool) -> str:
    s = (sev or "").lower()
    if s not in ("critical", "high", "medium", "low"):
        s = "critical" if (score or 0) >= 9 else "high" if (score or 0) >= 7 else "medium" if (score or 0) >= 4 else "low" if score else "medium"
    if kev and s in ("medium", "low"):
        s = "high"  # known exploitation in the wild raises the floor
    return s
