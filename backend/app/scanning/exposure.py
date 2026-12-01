"""Extended, non-destructive web exposure checks (spec 7.3, 7.2 admin interfaces, 7.10 remote access).

Only GET/OPTIONS/TRACE requests to a short curated list of paths. Every match is confirmed by
content markers, not by status code alone, so soft-404 pages do not produce findings. Secret
values are never stored: for .env files only the *number* of assignments and the first variable
names are recorded.
"""
from __future__ import annotations

import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass

from .checks import HttpResult, Observation, fetch, origin


class Throttle:
    """Simple per-run rate limiter (requests per second)."""

    def __init__(self, rps: int) -> None:
        self.interval = 1.0 / max(1, rps)
        self._next = 0.0

    def wait(self) -> None:
        now = time.monotonic()
        if now < self._next:
            time.sleep(self._next - now)
        self._next = max(now, self._next) + self.interval


@dataclass(frozen=True)
class Probe:
    rule_id: str
    path: str
    label: str
    match: Callable[[HttpResult], bool]


_ENV_LINE = re.compile(rb"^\s*([A-Z][A-Z0-9_]{1,63})\s*=", re.MULTILINE)


def _text(r: HttpResult, n: int = 8192) -> str:
    return r.body[:n].decode("utf-8", "replace")


def _is_env(r: HttpResult) -> bool:
    ctype = (r.header("content-type") or "").lower()
    return r.status == 200 and "html" not in ctype and len(_ENV_LINE.findall(r.body[:16384])) >= 2


PROBES: list[Probe] = [
    Probe("exposure.env_file", "/.env", ".env file", _is_env),
    Probe("exposure.git_repo", "/.git/HEAD", "Git HEAD",
          lambda r: r.status == 200 and (r.body[:16].startswith(b"ref: refs/") or re.fullmatch(rb"[0-9a-f]{40}\s*", r.body[:64]) is not None)),
    Probe("exposure.server_status", "/server-status", "Apache server-status",
          lambda r: r.status == 200 and "Apache Server Status" in _text(r)),
    Probe("exposure.phpinfo", "/phpinfo.php", "phpinfo()",
          lambda r: r.status == 200 and "phpinfo()" in _text(r, 65536) and "PHP Version" in _text(r, 65536)),
    Probe("exposure.ds_store", "/.DS_Store", ".DS_Store",
          lambda r: r.status == 200 and r.body[:8] == b"\x00\x00\x00\x01Bud1"),
    Probe("exposure.debug_endpoint", "/actuator/env", "Spring Boot Actuator env",
          lambda r: r.status == 200 and "propertySources" in _text(r, 65536)),
    Probe("exposure.debug_endpoint", "/debug/pprof/", "Go pprof",
          lambda r: r.status == 200 and "Types of profiles available" in _text(r)),
]

# Remote access / SSO portals (7.10): path + content marker. Detection only; no login attempts.
PORTALS: list[tuple[str, str, tuple[str, ...]]] = [
    ("/remote/login", "Fortinet FortiGate SSL VPN", ("ftnt-fortinet", "fgt_lang", "FortiGate")),
    ("/+CSCOE+/logon.html", "Cisco ASA / AnyConnect", ("webvpn", "CSCOE")),
    ("/global-protect/login.esp", "Palo Alto GlobalProtect", ("GlobalProtect",)),
    ("/dana-na/auth/url_default/welcome.cgi", "Ivanti Connect Secure (Pulse)", ("dana-na", "Pulse Secure", "Ivanti")),
    ("/vpn/index.html", "Citrix Gateway / NetScaler", ("Citrix Gateway", "NetScaler", "/vpn/resources/")),
    ("/adfs/ls/idpinitiatedsignon.aspx", "Microsoft AD FS", ("AD FS", "idpinitiatedsignon")),
    ("/owa/auth/logon.aspx", "Outlook Web Access", ("Outlook", "owaLogon")),
]

# Administrative interfaces (7.2): markers searched on the root page and on a few well-known paths.
ADMIN_MARKERS: list[tuple[str, tuple[str, ...]]] = [
    ("phpMyAdmin", ("phpMyAdmin", "pma_username")),
    ("Jenkins", ("[Jenkins]", "Jenkins-Crumb", "X-Jenkins")),
    ("Grafana", ("<title>Grafana", "grafana-app")),
    ("Kibana", ("<title>Kibana", "kbn-injected-metadata")),
    ("Portainer", ("<title>Portainer",)),
    ("Webmin", ("<title>Login to Webmin", "Webmin")),
    ("cPanel / WHM", ("cPanel", "WHM Login")),
    ("Apache Tomcat Manager", ("Tomcat Manager",)),
    ("RabbitMQ Management", ("<title>RabbitMQ Management",)),
    ("Plesk", ("<title>Plesk",)),
]
ADMIN_PATHS = ["/phpmyadmin/", "/manager/html"]

DEFAULT_PAGES: list[tuple[str, str]] = [
    ("nginx", "<title>Welcome to nginx!</title>"),
    ("Apache httpd", "Apache2 Default Page"),
    ("Apache httpd", "<h1>It works!</h1>"),
    ("Microsoft IIS", "<title>IIS Windows Server</title>"),
    ("Microsoft IIS", "iisstart.png"),
    ("Apache Tomcat", "If you're seeing this, you've successfully installed Tomcat"),
]


def _env_evidence(r: HttpResult) -> dict:
    names = [m.decode() for m in _ENV_LINE.findall(r.body[:16384])]
    return {"url": r.url, "status": r.status, "assignments_detected": len(names), "variable_names": names[:8],
            "note": "Variable values were not stored."}


def audit_exposure(scheme: str, host: str, ip: str, port: int, throttle: Throttle, should_cancel: Callable[[], bool]) -> tuple[list[Observation], dict]:
    loc = origin(scheme, host, port)
    obs: list[Observation] = []
    attrs: dict = {}

    def get(path: str, **kw) -> HttpResult | None:
        throttle.wait()
        return fetch(scheme, host, ip, port, path, timeout=8, **kw)

    # soft-404 baseline: a random path that must not exist
    baseline = get(f"/emprit-{secrets.token_hex(6)}")

    for p in PROBES:
        if should_cancel():
            return obs, attrs
        r = get(p.path)
        if r is None:
            continue
        hit = p.match(r)
        if hit and baseline is not None and baseline.status == r.status and baseline.body[:2048] == r.body[:2048]:
            hit = False  # identical to a random path: catch-all response, not a real file
        ev = _env_evidence(r) if p.rule_id == "exposure.env_file" and hit else \
            {"url": r.url, "status": r.status, "probe": p.label, "content_type": r.header("content-type")}
        obs.append(Observation(p.rule_id, "web", loc, f"{loc}{p.path}", "fail" if hit else "pass", ev, "http"))

    # HTTP TRACE
    r = get("/", method="TRACE", headers={"X-EMPRIT-Trace-Check": "1"})
    if r is not None:
        echoed = r.status == 200 and b"x-emprit-trace-check" in r.body[:4096].lower()
        obs.append(Observation("http.trace_enabled", "web", loc, loc, "fail" if echoed else "pass",
                               {"url": r.url, "method": "TRACE", "status": r.status, "echoed_request": echoed}, "http"))

    # CORS with an untrusted origin
    probe_origin = f"https://cors-check-{secrets.token_hex(4)}.invalid"
    r = get("/", headers={"Origin": probe_origin})
    if r is not None:
        acao = (r.header("access-control-allow-origin") or "").strip()
        acac = (r.header("access-control-allow-credentials") or "").strip().lower() == "true"
        reflected = acao == probe_origin
        ev = {"url": r.url, "origin_sent": probe_origin, "access-control-allow-origin": acao or None,
              "access-control-allow-credentials": acac}
        obs.append(Observation("http.cors_credentials", "web", loc, loc, "fail" if reflected and acac else "pass", ev, "http"))
        obs.append(Observation("http.cors_permissive", "web", loc, loc, "fail" if reflected and not acac else "pass", ev, "http"))

    # Default page / admin interface on the root
    root = get("/")
    if root is not None and 200 <= root.status < 300:
        body = _text(root, 32768)
        default = next((prod for prod, marker in DEFAULT_PAGES if marker in body), None)
        obs.append(Observation("web.default_page", "web", loc, loc, "fail" if default else "pass",
                               {"url": root.url, "status": root.status, "product": default}, "http"))
        headers_blob = " ".join(f"{k}: {v}" for k, v in root.headers)
        admin = next((name for name, markers in ADMIN_MARKERS if any(m in body or m in headers_blob for m in markers)), None)
        if admin:
            attrs["admin_interface"] = admin
            obs.append(Observation("web.admin_interface", "web", loc, f"{loc}/", "fail",
                                   {"url": root.url, "status": root.status, "product": admin}, "http"))
    for path in ADMIN_PATHS:
        r = get(path)
        if r is None:
            continue
        body = _text(r, 32768) + " " + " ".join(f"{k}: {v}" for k, v in r.headers)
        admin = next((name for name, markers in ADMIN_MARKERS if any(m in body for m in markers)), None) if r.status in (200, 401) else None
        if admin and not (baseline is not None and baseline.status == r.status and baseline.body[:2048] == r.body[:2048]):
            attrs["admin_interface"] = admin
        obs.append(Observation("web.admin_interface", "web", loc, f"{loc}{path}", "fail" if admin else "pass",
                               {"url": r.url, "status": r.status, "product": admin}, "http"))

    # Remote access / SSO portals (HTTPS only)
    if scheme == "https":
        portals = []
        for path, product, markers in PORTALS:
            if should_cancel():
                break
            r = get(path)
            if r is None:
                continue
            body = _text(r, 32768)
            found = r.status in (200, 401) and any(m in body for m in markers)
            if found and baseline is not None and baseline.body[:2048] == r.body[:2048]:
                found = False
            if found:
                portals.append(product)
            obs.append(Observation("web.remote_access_portal", "web", loc, f"{loc}{path}", "fail" if found else "pass",
                                   {"url": r.url, "status": r.status, "product": product if found else None}, "http"))
        if portals:
            attrs["remote_access"] = portals
    return obs, attrs
