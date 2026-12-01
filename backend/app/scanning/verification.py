"""Ownership verification for scope targets.

dns_txt   : TXT record  _emprit-verification.<domain>  =  "emprit-verification=<token>"
http_file : https://<domain-or-ip>/.well-known/emprit-verification.txt  containing <token>
            (falls back to http://). Fetched pinned to a validated public IP; redirects are not followed.
"""
from __future__ import annotations

from .checks import DnsClient, DnsLookupError, fetch
from .scope import public_ips

TXT_PREFIX = "emprit-verification="
WELL_KNOWN_PATH = "/.well-known/emprit-verification.txt"


def instructions(kind: str, value: str, token: str) -> dict:
    out: dict = {"http_file": {"url": f"https://{value}{WELL_KNOWN_PATH}", "content": token}}
    if kind == "domain":
        out["dns_txt"] = {"name": f"_emprit-verification.{value}", "type": "TXT", "value": f"{TXT_PREFIX}{token}"}
    return out


def verify_dns_txt(domain: str, token: str, dns: DnsClient) -> tuple[bool, str]:
    name = f"_emprit-verification.{domain}"
    try:
        records = dns.query(name, "TXT")
    except DnsLookupError:
        return False, f"DNS lookup for {name} failed; try again shortly."
    if records is None:
        return False, f"No TXT record found at {name}."
    if any(r.strip() == f"{TXT_PREFIX}{token}" for r in records):
        return True, f"TXT record found at {name}."
    return False, f"TXT record at {name} does not contain the expected value."


def verify_http_file(host: str, token: str) -> tuple[bool, str]:
    ips = [host] if host.replace(".", "").isdigit() or ":" in host else public_ips(host)
    if not ips:
        return False, f"{host} does not resolve to a public address."
    for scheme, port in (("https", 443), ("http", 80)):
        r = fetch(scheme, host, ips[0], port, WELL_KNOWN_PATH, timeout=8)
        if r is None:
            continue
        if r.status == 200 and r.body[:256].decode("utf-8", "replace").strip() == token:
            return True, f"Verification file found at {scheme}://{host}{WELL_KNOWN_PATH}."
        if r.status == 200:
            return False, "Verification file was found but its content does not match the token."
    return False, f"Verification file not found at {WELL_KNOWN_PATH}."
