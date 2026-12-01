"""Report categories and sections (spec §17). A template is a category plus a chosen set of sections."""
from __future__ import annotations

SECTIONS: dict[str, str] = {
    "executive_summary": "Executive summary",
    "rating": "Security rating",
    "posture": "Security posture overview",
    "assets": "Asset inventory",
    "finding_distribution": "Finding distribution",
    "critical_findings": "Critical findings",
    "finding_details": "Detailed findings with technical evidence",
    "remediation_progress": "Remediation progress",
    "validation_history": "Validation history",
    "improvement_plan": "Security improvement plan",
    "vulnerabilities": "Vulnerability intelligence",
    "apis": "API security",
    "dns_tls": "DNS, TLS and email security",
    "ransomware": "Ransomware intelligence",
    "brand": "Brand monitoring",
    "phishing": "Phishing analysis",
    "threat_news": "Relevant threat intelligence",
    "evidence_appendix": "Appendix: evidence",
    "methodology": "References and methodology",
}

# finding scope per category: rating modules whose findings the report covers (None = all)
CATEGORIES: dict[str, dict] = {
    "attack_surface": {"name": "Attack Surface Report", "modules": ["asm", "dns-tls", "api-security"],
                       "sections": ["executive_summary", "rating", "assets", "finding_distribution", "critical_findings", "dns_tls", "apis",
                                    "finding_details", "remediation_progress", "validation_history", "methodology"]},
    "vulnerability": {"name": "Vulnerability Report", "modules": ["vulnerability-intel"],
                      "sections": ["executive_summary", "vulnerabilities", "critical_findings", "finding_details", "remediation_progress",
                                   "validation_history", "methodology"]},
    "ransomware": {"name": "Ransomware Report", "modules": ["ransomware"], "sections": ["executive_summary", "ransomware", "methodology"]},
    "brand": {"name": "Brand Monitoring Report", "modules": ["brand"], "sections": ["executive_summary", "brand", "methodology"]},
    "phishing": {"name": "Phishing Report", "modules": [], "sections": ["executive_summary", "phishing", "brand", "methodology"]},
    "threat_intel": {"name": "Threat Intelligence Report", "modules": ["vulnerability-intel", "ransomware", "brand"],
                     "sections": ["executive_summary", "ransomware", "brand", "phishing", "vulnerabilities", "threat_news", "methodology"]},
    "rating": {"name": "Security Rating Report", "modules": None,
               "sections": ["executive_summary", "rating", "posture", "remediation_progress", "improvement_plan", "methodology"]},
    "executive": {"name": "Executive Summary", "modules": None,
                  "sections": ["executive_summary", "rating", "posture", "finding_distribution", "critical_findings", "improvement_plan"]},
    "unified": {"name": "Unified Security Assessment Report", "modules": None,
                "sections": ["executive_summary", "rating", "posture", "assets", "finding_distribution", "critical_findings", "vulnerabilities",
                             "apis", "dns_tls", "ransomware", "brand", "phishing", "threat_news", "finding_details", "remediation_progress",
                             "validation_history", "improvement_plan", "evidence_appendix", "methodology"]},
}


def public() -> dict:
    return {"categories": [{"key": k, "name": v["name"], "default_sections": v["sections"]} for k, v in CATEGORIES.items()],
            "sections": [{"key": k, "name": v} for k, v in SECTIONS.items()]}
