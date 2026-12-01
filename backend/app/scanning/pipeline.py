"""Scan pipeline: DISCOVERY → AUDIT → RISK ANALYSIS → FINDINGS → REMEDIATION → EVIDENCE.

Runs in the scanner worker. All tenant data access uses tenant-scoped transactions (RLS applies);
only scan bookkeeping (claim, cancel flag) uses system scope.
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select, text, update

from ..db import scoped_tx, system_tx
from ..models.asm import Asset, AssetChange, Scan, ScanEvent, ScopeExclusion, ScopeTarget
from urllib.parse import urlparse

from . import api_discovery, checks, exposure, intel, tools, udp, vulns
from ..intel import products as sw_products
from ..intel.correlate import correlate
from ..models.intel import ApiEndpoint
from .control import controls_for
from .checks import DnsClient, Observation, SystemDns
from .findings_engine import apply_observations, recompute_asset_risk
from .profiles import PROFILES, resolve as resolve_profile
from .rules import RULES
from .scope import Scope, TargetSpec, is_public, resolve
from .tools import Cancelled, EngineUnavailable

log = logging.getLogger("emprit.scan")
TRACKED_ATTRS = ("a", "aaaa", "cname", "title", "server", "status", "cert_sha256", "tech", "ct_latest", "provider_name", "registrar")


def _connect_scan(ips: list[str], ports: list[int], should_cancel: Callable[[], bool]) -> dict[str, set[int]]:
    """Built-in TCP connect fallback when naabu is unavailable."""
    out: dict[str, set[int]] = {ip: set() for ip in ips}

    def probe(job: tuple[str, int]) -> tuple[str, int, bool]:
        ip, port = job
        try:
            with socket.create_connection((ip, port), timeout=1.5):
                return ip, port, True
        except OSError:
            return ip, port, False

    jobs = [(ip, p) for ip in ips for p in ports]
    with ThreadPoolExecutor(max_workers=32) as pool:
        for ip, port, ok in pool.map(probe, jobs):
            if ok:
                out[ip].add(port)
    if should_cancel():
        raise Cancelled()
    return out


@dataclass
class Toolkit:
    dns: DnsClient = field(default_factory=SystemDns)
    subfinder: Callable = tools.subfinder
    dnsx: Callable = tools.dnsx
    httpx_probe: Callable = tools.httpx_probe
    naabu: Callable = tools.naabu
    nmap: Callable = tools.nmap_services
    resolve: Callable[[str], list[str]] = resolve
    rdap_domain: Callable = intel.rdap_domain
    rdap_ip: Callable = intel.rdap_ip
    ct_lookup: Callable = intel.ct_lookup
    udp_audit: Callable = udp.audit_udp
    nuclei: Callable = tools.nuclei
    ensure_intel: Callable = vulns.ensure_product_intel
    banner: Callable = vulns.grab_banner


class ScanRun:
    def __init__(self, scan_id: uuid.UUID, toolkit: Toolkit | None = None) -> None:
        self.scan_id = scan_id
        self.kit = toolkit or Toolkit()
        self._last_cancel_check = 0.0
        self._cancelled = False
        self.stats: dict = {}
        self.observations: list[Observation] = []
        self.asset_ids: dict[tuple[str, str], uuid.UUID] = {}

    # ------------------------------------------------------------------ bookkeeping
    def should_cancel(self) -> bool:
        if self._cancelled:
            return True
        now = time.monotonic()
        if now - self._last_cancel_check < 2:
            return False
        self._last_cancel_check = now
        with system_tx() as db:
            row = db.execute(select(Scan.cancel_requested).where(Scan.id == self.scan_id)).first()
            # a scan whose row is gone (e.g. its organization was deleted) must stop, not continue
            self._cancelled = row is None or bool(row[0])
        return self._cancelled

    def checkpoint(self) -> None:
        if self.should_cancel():
            raise Cancelled()

    def event(self, phase: str, message: str, level: str = "info") -> None:
        with scoped_tx("tenant", self.tenant_id) as db:
            db.add(ScanEvent(tenant_id=self.tenant_id, scan_id=self.scan_id, level=level, phase=phase, message=message[:2000]))
            db.execute(update(Scan).where(Scan.id == self.scan_id).values(phase=phase, heartbeat_at=datetime.now(timezone.utc)))

    # ------------------------------------------------------------------ entry point
    def execute(self) -> None:
        with system_tx() as db:
            scan = db.get(Scan, self.scan_id)
            if scan is None:
                return
            self.tenant_id, self.profile_key, target_ids = scan.tenant_id, scan.profile, list(scan.target_ids)
            options = dict(scan.options or {})
        base = PROFILES.get(self.profile_key)
        self.profile = resolve_profile(self.profile_key, options) if base and base.get("available") else base
        self.controls = controls_for(self.tenant_id)
        self.throttle = exposure.Throttle(self.controls.http_rps)
        self.host_source: dict[str, str] = {}
        self.domain_intel: dict[str, dict] = {}
        try:
            if not self.profile or not self.profile.get("available"):
                raise RuntimeError(f"Profile {self.profile_key!r} is not available")
            self.scope = self._load_scope(target_ids)
            if not self.scope.targets:
                raise RuntimeError("None of the selected targets is verified; nothing was scanned.")
            self.event("discovery", f"Scope: {len(self.scope.targets)} verified target(s), {len(self.scope.exclusions)} exclusion(s). Profile: {self.profile['name']}. Limits: {self.controls.port_rate} packets/s, {self.controls.http_rps} HTTP requests/s.")
            self._discovery()
            self.checkpoint()
            self._audit()
            self.checkpoint()
            self._risk_and_findings()
            self._finish("completed")
        except Cancelled:
            self.event(getattr(self, "_phase", "discovery"), "Scan stopped by user request (emergency stop).", "warning")
            self._finish("cancelled")
        except Exception as exc:  # noqa: BLE001 - recorded on the scan
            log.exception("scan %s failed", self.scan_id)
            msg = str(exc) if isinstance(exc, RuntimeError) else f"Internal error ({type(exc).__name__})."
            try:
                self.event("error", msg, "error")
            except Exception:  # noqa: BLE001
                pass
            self._finish("failed", msg)

    def _finish(self, status: str, error: str | None = None) -> None:
        with system_tx() as db:
            res = db.execute(update(Scan).where(Scan.id == self.scan_id).values(
                status=status, error=error, finished_at=datetime.now(timezone.utc), stats=self.stats,
                phase=None if status == "completed" else Scan.phase))
            if res.rowcount == 0:
                return  # the scan (or its organization) no longer exists: nothing to record or emit
            if status in ("completed", "failed"):
                from ..integrations.events import emit

                number = db.scalar(select(Scan.number).where(Scan.id == self.scan_id))
                emit(db, self.tenant_id, "scan.completed", {"scan": number, "status": status, "error": error,
                                                            "summary": f"Scan #{number} {status}" + (f": {error}" if error else ""),
                                                            **{k: v for k, v in (self.stats or {}).items() if isinstance(v, (int, str))}})
        if status == "completed":
            from ..posture.engine import safe_recalculate

            safe_recalculate(self.tenant_id, "scan completed")

    def _load_scope(self, target_ids: list[uuid.UUID]) -> Scope:
        with scoped_tx("tenant", self.tenant_id) as db:
            rows = db.scalars(select(ScopeTarget).where(ScopeTarget.id.in_(target_ids), ScopeTarget.status == "verified")).all()
            excl = db.scalars(select(ScopeExclusion.value)).all()
            known_subs = db.execute(select(Asset.value, Asset.scope_target_id).where(
                Asset.kind == "subdomain", Asset.status == "active", Asset.scope_target_id.in_(target_ids))).all()
        self.known_subdomains = [(v, t) for v, t in known_subs]
        return Scope([TargetSpec(str(r.id), r.kind, r.value, r.include_subdomains) for r in rows], list(excl))

    # ------------------------------------------------------------------ assets
    def _upsert_asset(self, db, kind: str, value: str, *, target_id: str | None, attribution: str, confidence: int,
                      parent_id: uuid.UUID | None = None, attrs: dict | None = None) -> uuid.UUID:
        now = datetime.now(timezone.utc)
        a = db.scalar(select(Asset).where(Asset.kind == kind, Asset.value == value).with_for_update())
        attrs = {k: v for k, v in (attrs or {}).items() if v is not None}
        if a is None:
            a = Asset(tenant_id=self.tenant_id, kind=kind, value=value, parent_id=parent_id,
                      scope_target_id=uuid.UUID(target_id) if target_id else None, attribution=attribution,
                      confidence=confidence, status="active", first_seen=now, last_seen=now, last_scan_id=self.scan_id,
                      attributes=attrs)
            db.add(a)
            db.flush()
            db.add(AssetChange(tenant_id=self.tenant_id, asset_id=a.id, scan_id=self.scan_id, change="new", after={"value": value}))
            self.stats["assets_new"] = self.stats.get("assets_new", 0) + 1
        else:
            if a.status == "removed":
                a.status = "active"
                db.add(AssetChange(tenant_id=self.tenant_id, asset_id=a.id, scan_id=self.scan_id, change="reappeared"))
            merged = dict(a.attributes or {})
            for k in TRACKED_ATTRS:
                if k in attrs and merged.get(k) not in (None, attrs[k]) and merged.get(k) != attrs[k]:
                    db.add(AssetChange(tenant_id=self.tenant_id, asset_id=a.id, scan_id=self.scan_id, change="changed",
                                       field=k, before=merged.get(k), after=attrs[k]))
            merged.update(attrs)
            a.attributes, a.last_seen, a.last_scan_id = merged, now, self.scan_id
            if attribution == "confirmed" and a.attribution != "confirmed":
                a.attribution, a.confidence = "confirmed", max(a.confidence, confidence)
            if parent_id and a.parent_id is None:
                a.parent_id = parent_id
        self.asset_ids[(kind, value)] = a.id
        return a.id

    def _mark_removed(self, db, kind: str, scope_target_ids: list[str], seen: set[str], parent_ids: list[uuid.UUID] | None = None) -> int:
        stmt = select(Asset).where(Asset.kind == kind, Asset.status == "active")
        if parent_ids is not None:
            stmt = stmt.where(Asset.parent_id.in_(parent_ids))
        else:
            stmt = stmt.where(Asset.scope_target_id.in_([uuid.UUID(t) for t in scope_target_ids]))
        n = 0
        for a in db.scalars(stmt.with_for_update()).all():
            if a.value not in seen:
                a.status = "removed"
                db.add(AssetChange(tenant_id=self.tenant_id, asset_id=a.id, scan_id=self.scan_id, change="removed",
                                   before={"value": a.value}))
                n += 1
        return n

    # ------------------------------------------------------------------ phase 1
    def _discovery(self) -> None:
        self._phase = "discovery"
        hosts: dict[str, TargetSpec] = {}
        domain_targets = [t for t in self.scope.targets if t.kind == "domain"]
        for t in domain_targets:
            hosts[t.value] = t
            self.host_source[t.value] = "scope target"
        if self.profile.get("intel"):
            for t in domain_targets:
                self.checkpoint()
                info: dict = {}
                reg = self.kit.rdap_domain(t.value)
                if reg is None:
                    self.event("discovery", f"RDAP registration data for {t.value} unavailable; expiry not assessed.", "warning")
                else:
                    info["registration"] = reg
                    days = intel.days_until(reg.get("expires"))
                    if days is not None:
                        self.observations.append(Observation(
                            "dns.domain_expiring", "domain", t.value, t.value, "fail" if days <= 30 else "pass",
                            {"domain": t.value, "expires": reg.get("expires"), "days_left": days, "registrar": reg.get("registrar"),
                             "source": "RDAP"}, "dns"))
                ct = self.kit.ct_lookup(t.value)
                if ct is None:
                    self.event("discovery", f"Certificate Transparency lookup for {t.value} unavailable.", "warning")
                else:
                    info["ct"] = ct
                    added = 0
                    for n in ct["names_in_domain"]:
                        if n not in hosts and self.scope.allows_host(n) and (t.include_subdomains or n == t.value):
                            hosts[n] = t
                            self.host_source[n] = "certificate transparency"
                            added += 1
                    self.event("discovery", f"Certificate Transparency: {ct['certificates_seen']} certificate(s) for {t.value}, "
                                            f"{added} new in-scope host(s), {len(ct['related_domains'])} related domain(s) recorded (not scanned).")
                self.domain_intel[t.value] = info
        if self.profile["subdomains"]:
            for t in domain_targets:
                if not t.include_subdomains:
                    continue
                self.checkpoint()
                try:
                    subs = self.kit.subfinder(t.value, self.should_cancel)
                    kept = [s for s in subs if self.scope.allows_host(s)]
                    self.event("discovery", f"subfinder: {len(subs)} passive result(s) for {t.value}, {len(kept)} in scope.")
                    for s in kept:
                        if s not in hosts:
                            hosts[s] = t
                            self.host_source[s] = "passive DNS sources"
                except EngineUnavailable as exc:
                    self.event("discovery", f"{exc}; subdomain enumeration skipped.", "warning")
        elif self.profile.get("dns") or self.profile.get("tls"):
            for value, tid in self.known_subdomains:
                if self.scope.allows_host(value):
                    self.host_source.setdefault(value, "inventory")
                    hosts.setdefault(value, next((t for t in self.scope.targets if t.id == str(tid)), domain_targets[0] if domain_targets else None))  # type: ignore[arg-type]

        self.checkpoint()
        resolved: dict[str, dict] = {}
        host_list = sorted(hosts)
        try:
            resolved = self.kit.dnsx(host_list, self.should_cancel) if host_list else {}
        except EngineUnavailable:
            self.event("discovery", "dnsx unavailable; using built-in resolver.", "warning")
        for h in host_list:
            if h not in resolved:
                ips = self.kit.resolve(h)
                resolved[h] = {"a": [i for i in ips if ":" not in i], "aaaa": [i for i in ips if ":" in i], "cname": []}

        self.host_ips: dict[str, list[str]] = {}
        self.ip_targets: dict[str, TargetSpec | None] = {}
        with scoped_tx("tenant", self.tenant_id) as db:
            for h in host_list:
                t = hosts[h]
                r = resolved.get(h, {})
                all_ips = list(r.get("a", [])) + list(r.get("aaaa", []))
                public = [ip for ip in all_ips if is_public(ipaddress.ip_address(ip)) and not self.scope._excluded_ip(ipaddress.ip_address(ip))]
                kind = "domain" if any(h == d.value for d in domain_targets) else "subdomain"
                cname = (r.get("cname") or [None])[0]
                prov = intel.provider_from_cname(cname)
                attrs = {"a": r.get("a", []), "aaaa": r.get("aaaa", []), "cname": r.get("cname") or None,
                         "resolves": bool(all_ips), "discovered_via": self.host_source.get(h)}
                if prov:
                    attrs.update({"provider": prov, "provider_name": prov["provider"]})
                di = self.domain_intel.get(h)
                if di:
                    if "registration" in di:
                        attrs["registration"] = di["registration"]
                        attrs["registrar"] = di["registration"].get("registrar")
                    if "ct" in di:
                        attrs["ct"] = {k: di["ct"][k] for k in ("certificates_seen", "recent")}
                        attrs["ct_latest"] = di["ct"]["latest_id"]
                        attrs["related_domains"] = di["ct"]["related_domains"]
                aid = self._upsert_asset(db, kind, h, target_id=t.id if t else None, attribution="confirmed",
                                         confidence=100 if kind == "domain" else 90, attrs=attrs)
                self.host_ips[h] = public
                for ip in public:
                    tgt = self.scope.target_for_ip(ip)
                    self._upsert_asset(db, "ip", ip, target_id=tgt.id if tgt else (t.id if t else None),
                                       attribution="confirmed" if tgt else "inferred", confidence=100 if tgt else 70,
                                       parent_id=aid, attrs={"resolved_from": h})
                    self.ip_targets[ip] = tgt
            for t in self.scope.targets:
                if t.kind in ("ip", "cidr"):
                    net = ipaddress.ip_network(t.value if t.kind == "cidr" else f"{t.value}/{32 if ':' not in t.value else 128}")
                    for ip in (net.hosts() if net.num_addresses > 2 else net):
                        s = str(ip)
                        if self.scope.allows_ip(s):
                            self._upsert_asset(db, "ip", s, target_id=t.id, attribution="confirmed", confidence=100)
                            self.ip_targets[s] = t
            removed = 0
            if self.profile["subdomains"]:
                subs_seen = {h for h in host_list}
                removed = self._mark_removed(db, "subdomain", [t.id for t in domain_targets if t.include_subdomains], subs_seen)
                removed += self._mark_removed(db, "ip", [t.id for t in domain_targets], set(self.ip_targets))
        if self.profile.get("intel"):
            enriched = 0
            for ip in sorted(self.ip_targets)[:30]:
                self.checkpoint()
                net = self.kit.rdap_ip(ip)
                if not net:
                    continue
                prov = intel.provider_from_org(net.get("organization"), net.get("network_name"))
                attrs = {"network": net}
                if prov:
                    attrs.update({"provider": prov, "provider_name": prov["provider"]})
                with scoped_tx("tenant", self.tenant_id) as db:
                    self._upsert_asset(db, "ip", ip, target_id=self.ip_targets[ip].id if self.ip_targets.get(ip) else None,
                                       attribution="confirmed" if self.ip_targets.get(ip) else "inferred",
                                       confidence=100 if self.ip_targets.get(ip) else 70, attrs=attrs)
                enriched += 1
            if self.ip_targets:
                self.event("discovery", f"RDAP network ownership retrieved for {enriched} of {len(self.ip_targets)} address(es).")
        self.stats.update({"hosts": len(host_list), "ips": len(self.ip_targets), "assets_removed": removed})
        self.event("discovery", f"Discovery complete: {len(host_list)} host(s), {len(self.ip_targets)} public IP address(es), {removed} asset(s) no longer observed.")

    def _probe_ips(self) -> list[str]:
        """Addresses that receive address-level probing (TCP port scan, UDP probes, banners): verified
        IP/CIDR scope plus every public address an in-scope hostname resolves to.

        Accepted risk (security audit run-1, F05, product owner decision 2026-12-01): the tenant controls
        its domain's DNS, so it can point a verified hostname at a third-party address that is then
        probed. Private, loopback and link-local addresses remain excluded (is_public)."""
        return sorted(self.ip_targets)

    # ------------------------------------------------------------------ phase 2
    def _audit(self) -> None:
        self._phase = "audit"
        open_ports: dict[str, set[int]] = {}
        ips = self._probe_ips()
        if self.profile.get("ports") and ips:
            ports = self.profile["ports"]
            self.event("audit", f"Port check: {len(ips)} address(es) × {len(ports)} ports (TCP connect, rate-limited).")
            try:
                open_ports = self.kit.naabu(ips, ports, self.should_cancel, rate=self.controls.port_rate)
            except EngineUnavailable:
                self.event("audit", "naabu unavailable; using built-in TCP connect check.", "warning")
                open_ports = _connect_scan(ips, ports, self.should_cancel)
            with scoped_tx("tenant", self.tenant_id) as db:
                ip_asset_ids = []
                for ip in ips:
                    ip_id = self.asset_ids.get(("ip", ip))
                    if ip_id:
                        ip_asset_ids.append(ip_id)
                    seen = set()
                    for port in sorted(open_ports.get(ip, set())):
                        value = f"{ip}:{port}/tcp"
                        seen.add(value)
                        t = self.ip_targets.get(ip)
                        self._upsert_asset(db, "service", value, target_id=t.id if t else None,
                                           attribution="confirmed" if t else "inferred", confidence=100 if t else 70,
                                           parent_id=ip_id, attrs={"port": port, "protocol": "tcp",
                                                                   "service_guess": checks.WELL_KNOWN.get(port)})
                    self.observations += checks.classify_ports(ip, open_ports.get(ip, set()), ports)
                    if ip_id:
                        self.stats["services_removed"] = self.stats.get("services_removed", 0) + self._mark_removed(db, "service", [], seen, [ip_id])
            self.stats["open_ports"] = sum(len(v) for v in open_ports.values())
            self.event("audit", f"Port check complete: {self.stats['open_ports']} open port(s).")
            self._service_detection(open_ports)
        self.checkpoint()

        # web & TLS
        endpoints: list[tuple[str, str, str, int]] = []   # (scheme, host, ip, port)
        for host, host_ips in sorted(self.host_ips.items()):
            if not host_ips:
                continue
            ip = host_ips[0]
            ports_open = open_ports.get(ip) if self.profile.get("ports") else None
            for scheme, port in (("https", 443), ("https", 8443), ("http", 80)):
                if ports_open is None:
                    if scheme == "https" and port == 443:
                        endpoints.append((scheme, host, ip, port))
                elif port in ports_open:
                    endpoints.append((scheme, host, ip, port))
        for ip, t in self.ip_targets.items():
            if t is not None and ip not in {e[2] for e in endpoints}:
                for scheme, port in (("https", 443), ("http", 80)):
                    if open_ports.get(ip) and port in open_ports[ip]:
                        endpoints.append((scheme, ip, ip, port))

        tech: dict[str, dict] = {}
        self.httpx_ran = False
        if self.profile.get("web") and self.host_ips:
            safe_hosts = [h for h, ips in self.host_ips.items() if ips]
            try:
                rows = self.kit.httpx_probe(safe_hosts, self.should_cancel, rate=self.controls.http_rps)
                self.httpx_ran = True
                for row in rows:
                    if row.get("host") and self.scope.allows_host(row["host"]):
                        tech[row["host"]] = row
            except EngineUnavailable:
                self.event("audit", "httpx unavailable; technology fingerprinting skipped.", "warning")

        web_count = 0
        self.web_seen: set[str] = set()
        self.web_attrs: dict[str, dict] = {}
        self.api_count = 0
        self.api_endpoint_count = 0
        https_hosts = {h for sch, h, _, _ in endpoints if sch == "https"}
        with scoped_tx("tenant", self.tenant_id) as db:
            for scheme, host, ip, port in endpoints:
                self.checkpoint()
                if not (self.scope.allows_host(host) or self.scope.allows_ip(ip)):
                    continue
                parent = self.asset_ids.get(("subdomain", host)) or self.asset_ids.get(("domain", host)) or self.asset_ids.get(("ip", ip))
                tgt = self.scope.target_for_host(host) or self.scope.target_for_ip(ip)
                origin = checks.origin(scheme, host, port)
                if scheme == "https":
                    web_obs, web_attrs = checks.audit_https(host, ip, port) if self.profile.get("web") else ([], {})
                    tls_obs, tls_info = checks.audit_tls(host, ip, port) if self.profile.get("tls") else ([], {})
                    if not web_attrs and not tls_info:
                        continue
                    fp = tech.get(host, {})
                    ex_attrs = {}
                    if self.profile.get("exposure"):
                        ex_obs, ex_attrs = exposure.audit_exposure(scheme, host, ip, port, self.throttle, self.should_cancel)
                        web_obs = web_obs + ex_obs
                    attrs = {**web_attrs, **ex_attrs, "scheme": scheme, "port": port, "ip": ip, "tech": fp.get("tech") or None,
                             "cert_sha256": tls_info.get("sha256"), "tls": tls_info or None}
                    self.web_seen.add(origin)
                    web_id = self._upsert_asset(db, "web", origin, target_id=tgt.id if tgt else None, attribution="confirmed",
                                                confidence=90, parent_id=parent, attrs=attrs)
                    self.web_attrs[origin] = attrs
                    self.observations += web_obs + tls_obs
                    web_count += 1
                    if self.profile.get("api"):
                        self._api_stage(db, scheme, host, ip, port, web_id, tgt)
                elif self.profile.get("web"):
                    obs = checks.audit_http_redirect(host, ip, port)
                    if obs and self.profile.get("exposure"):
                        ex_obs, _ = exposure.audit_exposure(scheme, host, ip, port, self.throttle, self.should_cancel)
                        obs = obs + [o for o in ex_obs if o.rule_id.startswith("exposure.")]
                    if obs:
                        self.web_seen.add(origin)
                        web_id = self._upsert_asset(db, "web", origin, target_id=tgt.id if tgt else None, attribution="confirmed",
                                                    confidence=90, parent_id=parent, attrs={"scheme": "http", "port": port, "ip": ip})
                        self.web_attrs[origin] = {"scheme": "http", "port": port, "tech": tech.get(host, {}).get("tech")}
                        self.observations += obs
                        web_count += 1
                        if self.profile.get("api") and host not in https_hosts:
                            self._api_stage(db, scheme, host, ip, port, web_id, tgt)
        self.stats["web_endpoints"] = web_count
        if self.profile.get("ports") and self.profile.get("web"):
            with scoped_tx("tenant", self.tenant_id) as db:
                # only endpoints whose host or address was examined in this run can be declared gone
                scanned_parents = [aid for (kind, value), aid in self.asset_ids.items()
                                   if kind in ("domain", "subdomain", "ip") and (value in self.host_ips or value in self.ip_targets)]
                self.stats["web_removed"] = self._mark_removed(db, "web", [], self.web_seen, scanned_parents)
        self.event("audit", f"Web/TLS{' and exposure' if self.profile.get('exposure') else ''} checks complete on {web_count} endpoint(s).")

        if self.profile.get("udp") and self._probe_ips():
            udp_open = 0
            with scoped_tx("tenant", self.tenant_id) as db:
                for ip in self._probe_ips():
                    self.checkpoint()
                    obs, ports_open = self.kit.udp_audit(ip)
                    self.observations += obs
                    t = self.ip_targets.get(ip)
                    for port in ports_open:
                        udp_open += 1
                        self._upsert_asset(db, "service", f"{ip}:{port}/udp", target_id=t.id if t else None,
                                           attribution="confirmed" if t else "inferred", confidence=100 if t else 70,
                                           parent_id=self.asset_ids.get(("ip", ip)),
                                           attrs={"port": port, "protocol": "udp", "service_guess": {53: "DNS", 123: "NTP", 161: "SNMP"}[port]})
            self.stats["udp_services"] = udp_open
            self.event("audit", f"Scoped UDP checks (DNS, NTP, SNMP — one protocol-valid request each): {udp_open} responding service(s).")

        if self.profile.get("api"):
            self.stats.update({"apis": self.api_count, "api_endpoints": self.api_endpoint_count})
            self.event("audit", f"API discovery: {self.api_count} API(s), {self.api_endpoint_count} endpoint(s) recorded; unauthenticated assessment only (BOLA/business-logic tests need authorised test accounts).")
        if self.profile.get("software"):
            self._software_stage(open_ports)
        if self.profile.get("nuclei"):
            self._nuclei_stage()

        if self.profile.get("dns"):
            with scoped_tx("tenant", self.tenant_id) as db:
                for t in self.scope.targets:
                    if t.kind != "domain":
                        continue
                    self.checkpoint()
                    obs, attrs = checks.audit_domain(t.value, self.kit.dns)
                    self._upsert_asset(db, "domain", t.value, target_id=t.id, attribution="confirmed", confidence=100,
                                       attrs={"email_security": attrs})
                    self.observations += obs
                for host in self.host_ips:
                    kind = "domain" if ("domain", host) in self.asset_ids else "subdomain"
                    obs, _ = checks.audit_cname(host, self.kit.dns, kind)
                    self.observations += obs
            self.event("audit", "DNS and email-security checks complete.")

    # ------------------------------------------------------------------ API, software, vulnerabilities
    def _api_stage(self, db, scheme: str, host: str, ip: str, port: int, web_id, tgt) -> None:
        api_obs, apis = api_discovery.discover_and_assess(scheme, host, ip, port, self.throttle, self.should_cancel, self.scope.allows_host)
        now = datetime.now(timezone.utc)
        for api in apis:
            api_id = self._upsert_asset(db, "api", api.base, target_id=tgt.id if tgt else None, attribution="confirmed",
                                        confidence=90, parent_id=web_id, attrs=api.attrs())
            self.api_count += 1
            for e in api.endpoints[:1000]:
                row = db.scalar(select(ApiEndpoint).where(ApiEndpoint.asset_id == api_id, ApiEndpoint.method == e["method"],
                                                          ApiEndpoint.path == e["path"]).with_for_update())
                m = api_discovery.VERSION_SEG.search(e["path"])
                if row is None:
                    row = ApiEndpoint(tenant_id=self.tenant_id, asset_id=api_id, method=e["method"], path=e["path"], source=e["source"], first_seen=now)
                    db.add(row)
                row.documented, row.auth_required, row.last_status = e["documented"], e["auth_required"], e["status"]
                row.spec_requires_auth = e.get("spec_requires_auth")
                row.version, row.last_seen = (f"v{m.group(1)}" if m else None), now
                self.api_endpoint_count += 1
        self.observations += api_obs

    def _service_detection(self, open_ports: dict[str, set[int]]) -> None:
        """Nmap service/version detection on the ports found open (profile option "services")."""
        self.services: dict[str, dict[int, dict]] = {}
        self.nmap_ran = False
        if not self.profile.get("services") or not any(open_ports.values()):
            return
        self.checkpoint()
        n_ports = sum(len(v) for v in open_ports.values())
        self.event("audit", f"Service detection: {n_ports} open port(s) on {len(open_ports)} address(es) (Nmap -sV, TCP connect, no scripts).")
        try:
            self.services = self.kit.nmap(open_ports, self.should_cancel, rate=self.controls.port_rate)
            self.nmap_ran = True
        except EngineUnavailable:
            self.event("audit", "nmap unavailable; service detection skipped (banners are still read).", "warning")
            return
        identified = 0
        with scoped_tx("tenant", self.tenant_id) as db:
            for ip, ports in self.services.items():
                t = self.ip_targets.get(ip)
                for port, info in sorted(ports.items()):
                    value = f"{ip}:{port}/tcp"
                    if ("service", value) not in self.asset_ids:
                        continue
                    probed = info.get("method") == "probed"
                    identified += 1 if probed and info.get("product") else 0
                    self._upsert_asset(db, "service", value, target_id=t.id if t else None,
                                       attribution="confirmed" if t else "inferred", confidence=100 if t else 70,
                                       attrs={"service_name": info.get("service"), "product": info.get("product") if probed else None,
                                              "version": info.get("version") if probed else None,
                                              "extrainfo": info.get("extrainfo") if probed else None,
                                              "cpe": info.get("cpe") or None if probed else None, "detected_by": "nmap"})
        self.stats["services_identified"] = identified
        self.event("audit", f"Service detection complete: {identified} product(s) identified.")

    def _software_stage(self, open_ports: dict[str, set[int]]) -> None:
        found: set[tuple[str, str]] = set()
        touched = []
        web_sources = {"header:server", "header:x-powered-by"} | ({"httpx"} if self.httpx_ran else set()) |             ({"portal"} if self.profile.get("exposure") else set())
        with scoped_tx("tenant", self.tenant_id) as db:
            for origin, attrs in self.web_attrs.items():
                aid = self.asset_ids.get(("web", origin))
                if not aid:
                    continue
                items = (sw_products.from_headers(attrs.get("server"), attrs.get("x_powered_by"))
                         + sw_products.from_httpx_tech(attrs.get("tech")))
                for portal in (attrs.get("remote_access") or []) + ([attrs["admin_interface"]] if attrs.get("admin_interface") else []):
                    items += sw_products.from_portal(portal)
                found |= set(vulns.upsert_software(db, self.tenant_id, self.scan_id, aid, sw_products.merge(items), web_sources))
                touched.append(aid)
            services = getattr(self, "services", {})
            nmap_ran = getattr(self, "nmap_ran", False)
            for ip, ports in open_ports.items():
                for port in sorted(ports):
                    value = f"{ip}:{port}/tcp"
                    sid = self.asset_ids.get(("service", value))
                    info = services.get(ip, {}).get(port)
                    banner = None
                    if port in vulns.BANNER_PORTS:
                        self.checkpoint()
                        self.throttle.wait()
                        banner = self.kit.banner(ip, port)
                    if not sid or not (banner or info):
                        continue
                    if banner:
                        t = self.ip_targets.get(ip)
                        self._upsert_asset(db, "service", value, target_id=t.id if t else None, attribution="confirmed" if t else "inferred",
                                           confidence=100 if t else 70, attrs={"banner": banner})
                    items = sw_products.merge(sw_products.from_nmap(info) + sw_products.from_banner(banner))
                    # a source counts as examined only when it produced a result for this port (a timed-out
                    # nmap host or an unread banner must not mark earlier detections as removed)
                    sources = ({"banner"} if banner else set()) | ({"nmap"} if nmap_ran and info else set())
                    found |= set(vulns.upsert_software(db, self.tenant_id, self.scan_id, sid, items, sources))
                    touched.append(sid)
        self.stats["software_identified"] = len(found)
        if found:
            try:
                n, fetched = self.kit.ensure_intel(found)
                if fetched:
                    self.event("audit", f"NVD: retrieved {n} CVE record(s) for {', '.join(fetched)}.")
            except Exception as exc:  # noqa: BLE001 - correlation still runs on existing data
                self.event("audit", f"NVD lookup failed ({type(exc).__name__}); correlating with existing intelligence only.", "warning")
        with scoped_tx("tenant", self.tenant_id) as db:
            counts = correlate(db, self.tenant_id, scan_id=self.scan_id, asset_ids=touched)
        self.stats.update({"vulns_new": counts["new"], "vulns_resolved": counts["resolved"], "vulns_reopened": counts["reopened"]})
        self.event("audit", f"Software & CVE correlation: {len(found)} product(s) identified; {counts['new']} new, "
                            f"{counts['still_open'] if 'still_open' in counts else 0} still present, {counts['resolved']} no longer affected. "
                            "Version-only matches are reported as potentially affected, never as confirmed.")

    def _nuclei_stage(self) -> None:
        if not self.controls.active_testing:
            self.event("audit", "Active vulnerability verification skipped: not enabled for this organization.", "warning")
            return
        urls = sorted(self.web_seen)
        if not urls:
            return
        self.event("audit", f"Active verification: curated non-destructive Nuclei templates against {len(urls)} endpoint(s) "
                            f"(templates {tools.nuclei_templates_version() or 'n/a'}; DoS, intrusive, fuzzing, brute-force and default-login templates excluded; no out-of-band callbacks).")
        try:
            rows = self.kit.nuclei(urls, self.should_cancel, rate=self.controls.http_rps)
        except EngineUnavailable as exc:
            self.event("audit", f"{exc}; active verification skipped.", "warning")
            return
        with scoped_tx("tenant", self.tenant_id) as db:
            webs = {a.value: a for a in db.scalars(select(Asset).where(Asset.kind == "web", Asset.value.in_(urls))).all()}
            obs, missing = vulns.nuclei_observations(db, rows, webs)
        if missing:
            from ..intel import feeds as intel_feeds

            for cve_id in sorted(set(missing))[:10]:
                try:
                    intel_feeds.fetch_cve(cve_id)
                except Exception:  # noqa: BLE001
                    pass
            with scoped_tx("tenant", self.tenant_id) as db:
                webs = {a.value: a for a in db.scalars(select(Asset).where(Asset.kind == "web", Asset.value.in_(urls))).all()}
                obs, _ = vulns.nuclei_observations(db, rows, webs)
        self.observations += obs
        self.stats["nuclei_matches"] = len(rows)
        self.event("audit", f"Active verification complete: {len(rows)} template match(es).")

    # ------------------------------------------------------------------ phases 3-6
    def _risk_and_findings(self) -> None:
        self._phase = "risk_analysis"
        fails = [o for o in self.observations if o.outcome == "fail"]
        by_sev: dict[str, int] = {}
        for o in fails:
            sev = RULES[o.rule_id].severity if o.rule_id in RULES else (o.meta or {}).get("severity", "info")
            by_sev[sev] = by_sev.get(sev, 0) + 1
        self.event("risk_analysis", f"{len(self.observations)} check result(s): {len(fails)} issue(s) observed "
                                    + ", ".join(f"{k} {v}" for k, v in sorted(by_sev.items())) + ".")
        self._phase = "findings"
        with scoped_tx("tenant", self.tenant_id) as db:
            counts = apply_observations(db, self.tenant_id, self.scan_id, self.observations, self.asset_ids)
            recompute_asset_risk(db, self.tenant_id)
        self.stats.update({"findings_new": counts["new"], "findings_reopened": counts["reopened"],
                           "findings_resolved": counts["resolved"], "findings_open_seen": counts["still_open"],
                           "observed_by_severity": by_sev})
        self.event("findings", f"Findings: {counts['new']} new, {counts['reopened']} reopened, {counts['resolved']} verified fixed, {counts['still_open']} still present.")
        rules_used = sorted({o.rule_id for o in fails})
        self.event("remediation", f"Remediation guidance attached from the rule catalogue for {len(rules_used)} rule(s).")
        self.event("evidence", f"Evidence stored: {counts['evidence']} record(s), each with a SHA-256 integrity hash. Cookie values and response bodies are not retained (except directory-listing excerpts).")
        self.stats["evidence_records"] = counts["evidence"]


from .control import claim_next, fail_stale  # noqa: E402,F401  (re-exported for the runner)
