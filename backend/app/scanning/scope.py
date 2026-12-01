"""Scope normalisation and enforcement.

Every network action taken by a scanner goes through ``Scope.allows_host`` / ``Scope.allows_ip``
and ``public_ips``. The scope is built from *verified* targets loaded from the database for the
scan's tenant, so a client can never widen it by crafting requests.

Private, loopback, link-local, multicast and reserved addresses are always refused (this also
prevents the scanner from reaching EMPRIT's own internal services) unless the installation runs in
development/test with EMPRIT_SCAN_ALLOW_PRIVATE=true.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field

from ..config import get_settings

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
MAX_IPV4_PREFIX = 24   # at most 256 addresses per CIDR target in Phase 2
MAX_IPV6_PREFIX = 120


class ScopeError(ValueError):
    pass


def normalise_domain(value: str) -> str:
    v = value.strip().lower().rstrip(".")
    if v.startswith("*."):
        v = v[2:]
    for prefix in ("https://", "http://"):
        if v.startswith(prefix):
            raise ScopeError("Enter a domain name, not a URL.")
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError("Invalid domain name.") from exc
    labels = v.split(".")
    if len(v) > 253 or len(labels) < 2 or not all(_LABEL.match(lb) for lb in labels) or labels[-1].isdigit():
        raise ScopeError("Invalid domain name.")
    return v


def private_allowed() -> bool:
    s = get_settings()
    return s.scan_allow_private and s.env in ("development", "test")


def is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if private_allowed():
        return not (ip.is_unspecified or ip.is_multicast)
    return ip.is_global and not ip.is_multicast


def normalise_target(kind: str, value: str) -> str:
    if kind == "domain":
        return normalise_domain(value)
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ScopeError("Invalid IP address.") from exc
        if not is_public(ip):
            raise ScopeError("Private, loopback, link-local and reserved addresses cannot be in scope.")
        return str(ip)
    if kind == "cidr":
        try:
            net = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError as exc:
            raise ScopeError("Invalid CIDR range.") from exc
        limit = MAX_IPV4_PREFIX if net.version == 4 else MAX_IPV6_PREFIX
        if net.prefixlen < limit:
            raise ScopeError(f"Ranges larger than /{limit} are not supported yet.")
        if not is_public(net.network_address) or not is_public(net.broadcast_address):
            raise ScopeError("Private, loopback, link-local and reserved ranges cannot be in scope.")
        return str(net)
    raise ScopeError("Unknown target type.")


def normalise_exclusion(value: str) -> str:
    v = value.strip().lower()
    try:
        return str(ipaddress.ip_network(v, strict=False))
    except ValueError:
        pass
    wildcard = v.startswith("*.")
    d = normalise_domain(v)
    return f"*.{d}" if wildcard else d


@dataclass
class TargetSpec:
    id: str
    kind: str
    value: str
    include_subdomains: bool


@dataclass
class Scope:
    targets: list[TargetSpec]
    exclusions: list[str] = field(default_factory=list)

    def _excluded_host(self, host: str) -> bool:
        for ex in self.exclusions:
            if ex.startswith("*."):
                base = ex[2:]
                if host == base or host.endswith("." + base):
                    return True
            elif host == ex:
                return True
        return False

    def _excluded_ip(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        for ex in self.exclusions:
            try:
                if ip in ipaddress.ip_network(ex, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def target_for_host(self, host: str) -> TargetSpec | None:
        host = host.lower().rstrip(".")
        if self._excluded_host(host):
            return None
        for t in self.targets:
            if t.kind != "domain":
                continue
            if host == t.value or (t.include_subdomains and host.endswith("." + t.value)):
                return t
        return None

    def allows_host(self, host: str) -> bool:
        return self.target_for_host(host) is not None

    def target_for_ip(self, ip_str: str) -> TargetSpec | None:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return None
        if self._excluded_ip(ip) or not is_public(ip):
            return None
        for t in self.targets:
            if t.kind == "ip" and ip == ipaddress.ip_address(t.value):
                return t
            if t.kind == "cidr" and ip in ipaddress.ip_network(t.value):
                return t
        return None

    def allows_ip(self, ip_str: str) -> bool:
        return self.target_for_ip(ip_str) is not None


def resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return []
    return sorted({i[4][0] for i in infos})


def public_ips(host: str, scope: Scope | None = None) -> list[str]:
    """Resolve and keep only addresses the scanner may contact."""
    out = []
    for ip in resolve(host):
        addr = ipaddress.ip_address(ip)
        if not is_public(addr):
            continue
        if scope is not None and scope._excluded_ip(addr):
            continue
        out.append(ip)
    return out
