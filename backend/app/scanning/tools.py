"""Wrappers for the bundled scanning engines (ProjectDiscovery tools and Nmap). Arguments are built
from validated values only (no shell), output is parsed (JSON lines, Nmap XML), and every run has a
timeout and honours cancellation."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from collections.abc import Callable

ENGINES = ("subfinder", "dnsx", "httpx", "naabu", "nuclei", "nmap")
VERSION_FLAGS = {"nmap": "--version"}   # the others accept -version
NUCLEI_TEMPLATES = "/opt/nuclei-templates"
NUCLEI_EXCLUDED_TAGS = "dos,intrusive,fuzz,fuzzing,bruteforce,brute-force,default-login,credential-stuffing,token-spray,osint,headless"


class EngineUnavailable(RuntimeError):
    pass


class Cancelled(RuntimeError):
    pass


def binary(name: str) -> str:
    from .engine_manager import resolve

    path = resolve(name)   # an activated managed version, else the image's built-in binary
    if not path:
        raise EngineUnavailable(f"{name} is not installed in this worker image")
    return path


class EngineFailed(EngineUnavailable):
    """The engine ran but reported a fatal error: its (empty) output must not be read as 'nothing found'."""


class EngineTimedOut(EngineFailed):
    """The engine was killed at its deadline: partial or empty output proves nothing."""


def _local_block(flags: list[str]) -> list[str]:
    """Engine flags that refuse private/loopback/link-local targets. Omitted only when the
    installation explicitly allows private scanning (development/test), mirroring scope.is_public."""
    from ..config import get_settings

    return [] if get_settings().scan_allow_private else flags


ENV_ALLOWLIST = ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR")


def engine_env() -> dict[str, str]:
    """Environment for third-party engine binaries: only what they need to run. Platform secrets
    (EMPRIT_SECRET_KEY, EMPRIT_DATA_KEY, database/Redis credentials, tokens) are never inherited."""
    import os

    return {k: os.environ[k] for k in ENV_ALLOWLIST if k in os.environ}


def run(name: str, args: list[str], stdin: str | None, *, timeout: int, should_cancel: Callable[[], bool],
        fatal_marker: str | None = None, strict_timeout: bool = False) -> list[dict]:
    """Run an engine and parse its JSON-lines output (see ``run_raw``)."""
    out = run_raw(name, args, stdin, timeout=timeout, should_cancel=should_cancel, fatal_marker=fatal_marker,
                  strict_timeout=strict_timeout)
    rows = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def run_raw(name: str, args: list[str], stdin: str | None, *, timeout: int, should_cancel: Callable[[], bool],
            fatal_marker: str | None = None, strict_timeout: bool = False) -> str:
    """Run an engine with stdout/stderr spooled to temporary files (a pipe could fill up and stall
    the engine), honouring timeout and cancellation; returns stdout. Raises EngineFailed when
    ``fatal_marker`` appears on stderr."""
    import tempfile

    with tempfile.TemporaryFile(mode="w+") as out_f, tempfile.TemporaryFile(mode="w+") as err_f:
        proc = subprocess.Popen([binary(name), *args], stdin=subprocess.PIPE, stdout=out_f, stderr=err_f, text=True, env=engine_env())
        timed_out = False
        try:
            if stdin is not None and proc.stdin:
                proc.stdin.write(stdin)
            if proc.stdin:
                proc.stdin.close()
            deadline = time.monotonic() + timeout
            while proc.poll() is None:
                if should_cancel():
                    proc.kill()
                    raise Cancelled()
                if time.monotonic() > deadline:
                    proc.kill()
                    timed_out = True
                    break
                time.sleep(0.5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
        out_f.seek(0)
        out = out_f.read()
        err_f.seek(0)
        err = err_f.read()[-4000:]
    if timed_out and strict_timeout:
        raise EngineTimedOut(f"{name} did not finish within {timeout}s")
    if fatal_marker and fatal_marker in err:
        line = next((ln for ln in err.splitlines() if fatal_marker in ln), "fatal error")
        raise EngineFailed(f"{name} failed: {line.strip()[:300]}")
    return out


def subfinder(domain: str, should_cancel: Callable[[], bool]) -> list[str]:
    rows = run("subfinder", ["-d", domain, "-silent", "-json", "-timeout", "20", "-max-time", "4", "-disable-update-check"],
               None, timeout=300, should_cancel=should_cancel)
    return sorted({str(r.get("host", "")).lower().rstrip(".") for r in rows if r.get("host")})


def dnsx(hosts: list[str], should_cancel: Callable[[], bool]) -> dict[str, dict]:
    if not hosts:
        return {}
    rows = run("dnsx", ["-silent", "-json", "-a", "-aaaa", "-cname", "-resp", "-retry", "2", "-rl", "50", "-disable-update-check"],
               "\n".join(hosts) + "\n", timeout=300, should_cancel=should_cancel)
    out = {}
    for r in rows:
        h = str(r.get("host", "")).lower().rstrip(".")
        if h:
            out[h] = {"a": r.get("a") or [], "aaaa": r.get("aaaa") or [], "cname": [c.rstrip(".") for c in (r.get("cname") or [])]}
    return out


def httpx_probe(hosts: list[str], should_cancel: Callable[[], bool], *, rate: int = 20) -> list[dict]:
    if not hosts:
        return []
    rows = run("httpx", ["-silent", "-json", "-title", "-status-code", "-tech-detect", "-web-server", "-ip",
                         "-ports", "80,443,8080,8443", *_local_block(["-e", "private-ips"]), "-timeout", "8", "-rate-limit", str(max(1, rate)), "-retries", "1",
                         "-no-color", "-disable-update-check"],
               "\n".join(hosts) + "\n", timeout=600, should_cancel=should_cancel)
    out = []
    for r in rows:
        out.append({
            "url": r.get("url"), "host": str(r.get("input") or r.get("host") or "").lower(), "scheme": r.get("scheme"),
            "port": int(r.get("port") or 0) if str(r.get("port") or "").isdigit() else None,
            "status": r.get("status_code") or r.get("status-code"), "title": r.get("title"),
            "webserver": r.get("webserver"), "tech": r.get("tech") or [],
        })
    return out


def naabu(ips: list[str], ports: list[int], should_cancel: Callable[[], bool], *, rate: int = 150) -> dict[str, set[int]]:
    if not ips:
        return {}
    rows = run("naabu", ["-silent", "-json", "-scan-type", "c", "-Pn", "-p", ",".join(map(str, ports)),
                         "-rate", str(max(10, rate)), "-timeout", "1500", "-retries", "1", "-disable-update-check"],
               "\n".join(ips) + "\n", timeout=1200, should_cancel=should_cancel)
    out: dict[str, set[int]] = {ip: set() for ip in ips}
    for r in rows:
        ip = r.get("ip") or r.get("host")
        port = r.get("port")
        if isinstance(port, dict):
            port = port.get("Port") or port.get("port")
        try:
            out.setdefault(str(ip), set()).add(int(port))
        except (TypeError, ValueError):
            continue
    return out


NMAP_HOST_TIMEOUT = 300   # seconds per address


def nmap_args(ip: str, ports: list[int], *, rate: int = 150) -> list[str]:
    """Service/version detection on already-open TCP ports only.

    TCP connect scan as an unprivileged user (no raw sockets: the scanner container keeps all
    capabilities dropped), no host discovery, no DNS resolution, no NSE scripts and no OS detection.
    Version probes are the standard, non-destructive nmap-service-probes."""
    return ["-sT", "-sV", "--unprivileged", "-Pn", "-n", "--open", "-p", ",".join(str(p) for p in sorted(set(ports))),
            "--max-retries", "1", "--host-timeout", f"{NMAP_HOST_TIMEOUT}s", "--max-rate", str(max(10, rate)),
            "-oX", "-", ip]


def parse_nmap_xml(xml: str) -> dict[str, dict[int, dict]]:
    """{ip: {port: {service, product, version, extrainfo, method, conf, cpe: [...]}}} for open TCP ports.
    Values come from the target's responses: they are length-limited and treated as data only."""
    from defusedxml.ElementTree import ParseError, fromstring

    out: dict[str, dict[int, dict]] = {}
    if not xml.strip():
        return out
    try:
        root = fromstring(xml)
    except ParseError:
        return out
    for host in root.findall("host"):
        addr = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not addr:
            continue
        for port in host.findall("ports/port"):
            state = port.find("state")
            if port.get("protocol") != "tcp" or state is None or state.get("state") != "open":
                continue
            try:
                num = int(port.get("portid") or 0)
            except ValueError:
                continue
            svc = port.find("service")
            info: dict = {"service": None, "product": None, "version": None, "extrainfo": None, "method": None,
                          "conf": None, "cpe": []}
            if svc is not None:
                for k in ("product", "version", "extrainfo", "method"):
                    v = svc.get(k)
                    info[k] = v[:160] if v else None
                info["service"] = (svc.get("name") or "")[:40] or None
                info["conf"] = int(svc.get("conf")) if (svc.get("conf") or "").isdigit() else None
                info["cpe"] = [(c.text or "")[:200] for c in svc.findall("cpe") if c.text][:5]
            out.setdefault(addr, {})[num] = info
    return out


def nmap_services(open_ports: dict[str, set[int]], should_cancel: Callable[[], bool], *, rate: int = 150) -> dict[str, dict[int, dict]]:
    """Identify the services listening on the given open ports (one nmap run per address).
    Addresses outside the public range are refused unless private scanning is allowed."""
    import ipaddress

    from .scope import is_public

    out: dict[str, dict[int, dict]] = {}
    for ip, ports in sorted(open_ports.items()):
        if not ports:
            continue
        try:
            if not is_public(ipaddress.ip_address(ip)):
                continue
        except ValueError:
            continue
        if should_cancel():
            raise Cancelled()
        xml = run_raw("nmap", nmap_args(ip, sorted(ports), rate=rate), None, timeout=NMAP_HOST_TIMEOUT + 60,
                      should_cancel=should_cancel)
        found = parse_nmap_xml(xml).get(ip)
        if found:
            out[ip] = found
    return out


def nuclei(urls: list[str], should_cancel: Callable[[], bool], *, rate: int = 10) -> list[dict]:
    """Active, non-destructive verification with curated templates. Excludes DoS, intrusive,
    fuzzing, brute-force and default-credential templates; no out-of-band (interactsh) callbacks;
    request/response bodies are omitted from output."""
    if not urls:
        return []
    import os

    dirs = [os.path.join(NUCLEI_TEMPLATES, "http", d) for d in ("cves", "vulnerabilities", "exposures", "misconfiguration", "takeovers")]
    dirs = [d for d in dirs if os.path.isdir(d)]
    if not dirs:
        raise EngineUnavailable("nuclei templates are not installed in this worker image")
    # -as: technology-aware automatic scan — only templates relevant to detected technologies run,
    # which keeps request volume proportionate at conservative rate limits.
    args = ["-as", *_local_block(["-lna"]), "-ud", NUCLEI_TEMPLATES, "-jsonl", "-silent", "-nc", "-ni", "-duc", "-or", "-pt", "http", "-severity", "critical,high,medium",
            "-etags", NUCLEI_EXCLUDED_TAGS, "-rl", str(max(1, rate)), "-c", "10", "-bs", "10", "-timeout", "8", "-retries", "1",
            "-H", "User-Agent: EMPRIT-ASM/0.4 (+authorized security assessment)"]
    for d in dirs:
        args += ["-t", d]
    return run("nuclei", args, "\n".join(urls) + "\n", timeout=3600, should_cancel=should_cancel, fatal_marker="[FTL]")



def nuclei_template(url: str, template_id: str, should_cancel: Callable[[], bool], *, rate: int = 10) -> list[dict]:
    """Re-run exactly one curated template against one URL (finding revalidation)."""
    import os
    import re

    if not re.fullmatch(r"[A-Za-z0-9._-]{1,120}", template_id or ""):
        raise EngineUnavailable("invalid template identifier")
    roots = [os.path.join(NUCLEI_TEMPLATES, "http", d) for d in ("cves", "vulnerabilities", "exposures", "misconfiguration", "takeovers")]
    path = None
    for root in roots:
        for dirpath, _dirs, files in os.walk(root):
            if f"{template_id}.yaml" in files:
                path = os.path.join(dirpath, f"{template_id}.yaml")
                break
        if path:
            break
    if path is None:
        raise EngineUnavailable(f"template {template_id} is not in the curated template set")
    args = [*_local_block(["-lna"]), "-ud", NUCLEI_TEMPLATES, "-t", path, "-jsonl", "-silent", "-nc", "-ni", "-duc", "-or", "-pt", "http",
            "-etags", NUCLEI_EXCLUDED_TAGS, "-rl", str(max(1, rate)), "-c", "2", "-timeout", "8", "-retries", "1",
            "-H", "User-Agent: EMPRIT-ASM/0.4 (+authorized security assessment)"]
    return run("nuclei", args, url + "\n", timeout=600, should_cancel=should_cancel, fatal_marker="[FTL]")


def nuclei_templates_version() -> str | None:
    import os

    try:
        with open(os.path.join(NUCLEI_TEMPLATES, "VERSION"), encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return None
