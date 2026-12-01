# Third-party components bundled in EMPRIT images

License review is required before any engine is added. Versions are pinned; binaries are verified against
the SHA-256 values published in each project's official release checksum file (see `backend/Dockerfile`).

| Component | Version | License | Use | Source |
| --- | --- | --- | --- | --- |
| subfinder | 2.17.0 | MIT | Passive subdomain enumeration | https://github.com/projectdiscovery/subfinder |
| dnsx | 1.3.1 | MIT | Bulk DNS resolution | https://github.com/projectdiscovery/dnsx |
| httpx | 1.12.0 | MIT | Web probing, title and technology fingerprinting | https://github.com/projectdiscovery/httpx |
| naabu | 2.7.0 | MIT | TCP connect port checks | https://github.com/projectdiscovery/naabu |
| libpcap | Debian bookworm package | BSD-3-Clause | Runtime dependency of naabu | Debian archive |
| nmap (+ nmap-common) | 7.93 (Debian bookworm package) | Nmap Public Source License (NPSL) | Service and version detection (`-sT -sV`, unprivileged, no NSE scripts) on ports found open | Debian archive; https://nmap.org |
| nuclei | 3.11.1 | MIT | Active, non-destructive verification (opt-in per organization) | https://github.com/projectdiscovery/nuclei |
| nuclei-templates | 10.5.3 (http: cves, vulnerabilities, exposures, misconfiguration, takeovers) | MIT | Templates for Nuclei; archive SHA-256 pinned in the Dockerfile (no upstream checksum file) | https://github.com/projectdiscovery/nuclei-templates |

**Nmap licensing.** Nmap is not part of this repository: the scanner image installs it from the Debian archive
when the image is built, and EMPRIT runs it as a separate program. If you publish pre-built scanner images or
ship EMPRIT inside a commercial product, review the NPSL (https://nmap.org/npsl/); redistribution in proprietary
products requires an Nmap OEM licence. To build without Nmap, remove it from the scanner stage of
`backend/Dockerfile`; service detection is then skipped with a warning and banners are still read.

Intelligence data sources (fetched at runtime, not bundled): NVD CVE API 2.0 (NIST, public domain), CISA KEV
(public domain), FIRST EPSS (free use with attribution), GitHub Advisory Database (CC-BY 4.0, optional token).

Threat-intelligence sources (Phase 5, fetched at runtime):

| Source | Use | Terms / notes |
| --- | --- | --- |
| ransomware.live API | Ransomware groups and leak-site claims | Free API, rate-limited; attribution link kept on every record. Review its terms before commercial use. Onion links and screenshots are not stored. |
| MITRE ATT&CK (mitre/cti, Enterprise) | Groups, software, techniques | ATT&CK terms of use (royalty-free, attribution to MITRE). |
| OpenPhish community feed | Phishing URL reputation | Free community feed; non-commercial use per OpenPhish terms. |
| crt.sh | Certificate Transparency search for brand names | Public service by Sectigo; best effort, slow for broad queries. |
| RDAP (rdap.org bootstrap) | Domain registration data | Public registry data. |
| BleepingComputer, The Hacker News, SecurityWeek, Krebs on Security, The Record, Dark Reading, CISA advisories (RSS) | Cyber news | Headlines, short summaries and links only, with source attribution; full articles are not copied. |

Python dependency added: defusedxml 0.7.1 (PSF) — safe XML parsing of news feeds.

Phase 7 additions:

| Component | Version | License | Use |
| --- | --- | --- | --- |
| WeasyPrint | 63.1 | BSD-3-Clause | HTML/CSS → PDF reports |
| Jinja2 | 3.1.4 | BSD-3-Clause | Report templates |
| Pillow | 11.0.0 | MIT-CMU (HPND) | Logo validation and re-encoding |
| python-multipart | 0.0.19 | Apache-2.0 | File uploads (logos, report verification) |
| Pango / HarfBuzz (Debian) | bookworm | LGPL-2.1+ / MIT | Text layout for WeasyPrint (dynamically linked system libraries) |
| Inter (fonts-inter) | Debian bookworm | SIL OFL 1.1 | Report typeface |
| DejaVu Sans Mono (fonts-dejavu-core) | Debian bookworm | Bitstream Vera / public domain | Monospace in reports |

Engine updates installed through the Engine Manager come from the official ProjectDiscovery GitHub releases (MIT)
and are verified against each release's published SHA-256 checksum file.

Python and JavaScript dependencies are pinned in `backend/requirements.txt` and
`frontend/package-lock.json`. testssl.sh (GPL-2.0) is not bundled; TLS checks are implemented natively.

## Updating an engine

1. Read the release notes for breaking CLI or output changes.
2. Take the SHA-256 for `<tool>_<version>_linux_amd64.zip` from the release's checksum file.
3. Update the `ARG` pair in `backend/Dockerfile`, rebuild `scanner`, and run the engine flag check and the
   test suite. The engine self-test reports the new version in platform health.
