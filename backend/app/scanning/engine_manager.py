"""Security engine update manager (spec §19).

Secure update process for the bundled ProjectDiscovery engines:
  1. trusted source  — the engine's official GitHub releases (projectdiscovery/<engine>) over HTTPS;
  2. integrity       — the archive's SHA-256 must match the release's published checksums file;
  3. compatibility   — the new binary must report the expected version and still support every flag
                       EMPRIT passes to it;
  4. backup          — the previous version stays installed (built-in image binary is never touched);
  5–6. install       — extracted (only the engine binary, no scripts) into the engines volume;
  7. health check    — version self-test;
  8. commit/rollback — activation switches a pointer file atomically, only while no scan is running;
                       rollback re-activates the previous version or the image's built-in binary.
Jobs run in the scanner process between scans, so binaries are never replaced under a running job.
"""
from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import platform
import re
import shutil
import subprocess
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import httpx
from sqlalchemy import func, select

from ..db import system_tx
from ..models.asm import Scan
from ..models.ops import EngineInstall, EngineJob, UpdateEvent

log = logging.getLogger("emprit.engines")
ROOT = Path(os.environ.get("EMPRIT_ENGINE_DIR", "/opt/emprit/engines"))
ACTIVE = ROOT / "active.json"
REPOS = {"subfinder": "projectdiscovery/subfinder", "dnsx": "projectdiscovery/dnsx", "httpx": "projectdiscovery/httpx",
         "naabu": "projectdiscovery/naabu", "nuclei": "projectdiscovery/nuclei"}
# flags EMPRIT relies on: a release that drops one is refused as incompatible
REQUIRED_FLAGS = {
    "subfinder": ["-silent", "-all", "-json"],
    "dnsx": ["-json", "-silent", "-resp"],
    "httpx": ["-json", "-silent", "-tech-detect", "-rl"],
    "naabu": ["-json", "-silent", "-rate", "-scan-type"],
    "nuclei": ["-as", "-ud", "-jsonl", "-etags", "-duc", "-ni", "-or", "-pt", "-rl"],
}
MAX_ARCHIVE = 200 * 1024 * 1024
_VERSION = re.compile(r"v?(\d+\.\d+\.\d+)")


def arch() -> str:
    m = platform.machine().lower()
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(m, m)


# ------------------------------------------------------------------ resolution used by tools.binary()
_cache: tuple[float, dict] = (0.0, {})


def active_map() -> dict:
    global _cache
    try:
        mtime = ACTIVE.stat().st_mtime
    except OSError:
        return {}
    if mtime != _cache[0]:
        try:
            _cache = (mtime, json.loads(ACTIVE.read_text()))
        except (OSError, ValueError):
            return {}
    return _cache[1]


def resolve(name: str) -> str | None:
    entry = active_map().get(name)
    if entry:
        p = Path(entry.get("path", ""))
        if p.is_file() and os.access(p, os.X_OK) and ROOT in p.parents:
            return str(p)
    return shutil.which(name)


def version_of(path: str) -> str | None:
    try:
        p = subprocess.run([path, "-version"], capture_output=True, text=True, timeout=30, env=_engine_env())
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = _VERSION.search((p.stdout or "") + (p.stderr or ""))
    return m.group(1) if m else None


def builtin_path(name: str) -> str | None:
    return shutil.which(name)


# ------------------------------------------------------------------ release source
def _gh() -> httpx.Client:
    from ..config import get_settings

    h = {"Accept": "application/vnd.github+json", "User-Agent": "EMPRIT-engine-manager"}
    tok = get_settings().github_token
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return httpx.Client(headers=h, timeout=30, follow_redirects=True)


def latest_release(engine: str) -> dict:
    with _gh() as c:
        r = c.get(f"https://api.github.com/repos/{REPOS[engine]}/releases/latest")
        r.raise_for_status()
        j = r.json()
    return {"version": str(j.get("tag_name", "")).lstrip("v"), "published": j.get("published_at"), "url": j.get("html_url"),
            "notes": (j.get("body") or "")[:6000]}


def release(engine: str, version: str) -> dict:
    with _gh() as c:
        r = c.get(f"https://api.github.com/repos/{REPOS[engine]}/releases/tags/v{version}")
        r.raise_for_status()
        return r.json()


# ------------------------------------------------------------------ jobs
def _event(component: str, action: str, status: str, *, frm: str | None = None, to: str | None = None, detail: str | None = None,
           actor: str | None = None) -> None:
    with system_tx() as db:
        db.add(UpdateEvent(category="engine", component=component, action=action, from_version=frm, to_version=to, status=status,
                           detail=(detail or "")[:2000] or None, actor=actor))
        from .. import audit

        audit.record_system(db, f"engine.{action}", target_type="engine", target_id=component,
                            metadata={"from": frm, "to": to, "status": status, "detail": (detail or "")[:300]})


def install(engine: str, version: str) -> str:
    """Download, verify, extract and health-check one release. Returns the installed binary path."""
    if engine not in REPOS or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("unknown engine or invalid version")
    rel = release(engine, version)
    assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
    archive = f"{engine}_{version}_linux_{arch()}.zip"
    sums = f"{engine}_{version}_checksums.txt"
    if archive not in assets or sums not in assets:
        raise RuntimeError(f"release v{version} has no {archive} or {sums}")
    for url in (assets[archive], assets[sums]):
        if not url.startswith(f"https://github.com/{REPOS[engine]}/releases/download/"):
            raise RuntimeError("asset is not hosted on the official release page")
    with _gh() as c:
        checks = c.get(assets[sums]).raise_for_status().text
        expected = next((line.split()[0] for line in checks.splitlines() if line.strip().endswith(archive)), None)
        if not expected or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise RuntimeError("checksum for the archive not found in the release checksum file")
        buf = io.BytesIO()
        with c.stream("GET", assets[archive]) as r:
            r.raise_for_status()
            for chunk in r.iter_bytes():
                buf.write(chunk)
                if buf.tell() > MAX_ARCHIVE:
                    raise RuntimeError("archive exceeds the size limit")
    data = buf.getvalue()
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise RuntimeError(f"checksum mismatch: expected {expected}, got {actual}")
    # Trust on first use: a version installed before must keep the same digest. Release assets that
    # were replaced after publication (e.g. a compromised upstream account) are refused.
    with system_tx() as db:
        known = db.scalar(select(EngineInstall.sha256).where(EngineInstall.engine == engine, EngineInstall.version == version,
                                                             EngineInstall.sha256.is_not(None)))
    if known and known != actual:
        raise RuntimeError(f"refused: {engine} {version} was installed before with digest {known[:16]}…, "
                           f"the release now serves {actual[:16]}… (assets changed after publication)")
    dest_dir = ROOT / engine / version
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        member = next((m for m in z.infolist() if Path(m.filename).name == engine and not m.is_dir()), None)
        if member is None:
            raise RuntimeError("engine binary not found in the archive")
        if member.file_size > MAX_ARCHIVE * 3:
            raise RuntimeError("engine binary exceeds the size limit when decompressed")
        with tempfile.NamedTemporaryFile(dir=dest_dir, delete=False) as tmp:
            tmp.write(z.read(member))
            tmp_path = Path(tmp.name)
    tmp_path.chmod(0o755)
    target = dest_dir / engine
    tmp_path.replace(target)
    got = version_of(str(target))
    if got != version:
        raise RuntimeError(f"health check failed: binary reports version {got!r}")
    help_text = subprocess.run([str(target), "-h"], capture_output=True, text=True, timeout=30, env=_engine_env())
    blob = (help_text.stdout or "") + (help_text.stderr or "")
    missing = [f for f in REQUIRED_FLAGS[engine] if not re.search(rf"(^|[\s,]){re.escape(f)}([\s,]|$)", blob, re.M)]
    if missing:
        raise RuntimeError(f"incompatible: flags no longer supported: {', '.join(missing)}")
    with system_tx() as db:
        row = db.scalar(select(EngineInstall).where(EngineInstall.engine == engine, EngineInstall.version == version))
        if row is None:
            row = EngineInstall(engine=engine, version=version, source_url=assets[archive], sha256=actual, status="installed")
            db.add(row)
        row.status, row.sha256, row.health = "installed", actual, {"version": got, "flags_checked": REQUIRED_FLAGS[engine]}
        row.release_notes = (rel.get("body") or "")[:6000]
    return str(target)


def scans_running() -> int:
    with system_tx() as db:
        return db.scalar(select(func.count()).select_from(Scan).where(Scan.status == "running")) or 0


def _write_active(m: dict) -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    tmp = ACTIVE.with_suffix(".tmp")
    tmp.write_text(json.dumps(m, indent=2))
    tmp.replace(ACTIVE)


def current_version(engine: str) -> str | None:
    p = resolve(engine)
    return version_of(p) if p else None


def activate(engine: str, version: str | None) -> None:
    """Point the engine to an installed version (None = the image's built-in binary)."""
    m = dict(active_map())
    if version is None:
        m.pop(engine, None)
    else:
        path = ROOT / engine / version / engine
        if not path.is_file():
            raise RuntimeError(f"{engine} {version} is not installed")
        m[engine] = {"version": version, "path": str(path), "activated_at": datetime.now(timezone.utc).isoformat()}
    _write_active(m)
    with system_tx() as db:
        for row in db.scalars(select(EngineInstall).where(EngineInstall.engine == engine)).all():
            if row.version == version:
                row.status, row.activated_at = "active", datetime.now(timezone.utc)
            elif row.status == "active":
                row.status = "superseded"


def run_job(job_id: int, worker: str = "scanner") -> None:
    with system_tx() as db:
        j = db.get(EngineJob, job_id)
        engine, action, version, requested_by = j.engine, j.action, j.version, j.requested_by
    before = current_version(engine)
    try:
        if action in ("activate", "rollback") and scans_running():
            with system_tx() as db:
                db.get(EngineJob, job_id).status = "waiting"
                db.get(EngineJob, job_id).detail = "Waiting until no scan is running."
            return
        if action == "install":
            install(engine, version)
            if scans_running():
                with system_tx() as db:
                    j = db.get(EngineJob, job_id)
                    j.status, j.detail = "waiting", "Installed and verified; activation waits until no scan is running."
                    j.action = "activate"
                _event(engine, "install", "ok", frm=before, to=version, detail="checksum and compatibility verified")
                return
            activate(engine, version)
            detail = "installed, verified (checksum, version, flags) and activated"
        elif action == "activate":
            activate(engine, version)
            detail = "activated"
        else:  # rollback
            with system_tx() as db:
                prev = db.scalar(select(EngineInstall).where(EngineInstall.engine == engine, EngineInstall.status == "superseded")
                                 .order_by(EngineInstall.activated_at.desc().nullslast()).limit(1))
                prev_version = prev.version if prev else None
            activate(engine, prev_version)
            version = prev_version or "built-in"
            detail = f"rolled back to {version}"
        after = current_version(engine)
        if action != "rollback" and after != version:
            activate(engine, None if before is None else (before if (ROOT / engine / str(before)).exists() else None))
            raise RuntimeError(f"post-activation health check failed (reports {after}); rolled back")
        from . import engines
        from .. import ratelimit

        engines.publish(ratelimit.client(), engines.self_test())
        with system_tx() as db:
            j = db.get(EngineJob, job_id)
            j.status, j.detail, j.finished_at = "done", detail, datetime.now(timezone.utc)
        _event(engine, action, "ok", frm=before, to=after, detail=detail)
    except Exception as exc:  # noqa: BLE001
        log.exception("engine job %s failed", job_id)
        with system_tx() as db:
            j = db.get(EngineJob, job_id)
            j.status, j.detail, j.finished_at = "failed", f"{type(exc).__name__}: {str(exc)[:500]}", datetime.now(timezone.utc)
            if action == "install":
                row = db.scalar(select(EngineInstall).where(EngineInstall.engine == engine, EngineInstall.version == version))
                if row is not None and row.status != "active":
                    row.status = "failed"
        if action == "install" and version and (active_map().get(engine) or {}).get("version") != version:
            shutil.rmtree(ROOT / engine / version, ignore_errors=True)   # never leave an unverified binary behind
        _event(engine, action, "failed", frm=before, to=version, detail=str(exc))


def claim_job() -> int | None:
    with system_tx() as db:
        j = db.scalar(select(EngineJob).where(EngineJob.status.in_(("queued", "waiting"))).order_by(EngineJob.created_at)
                      .with_for_update(skip_locked=True).limit(1))
        if j is None:
            return None
        if j.status == "queued":
            j.status = "running"
        return j.id


def _engine_env() -> dict[str, str]:
    from .tools import engine_env

    return engine_env()
