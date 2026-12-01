"""Tolerant version comparison for CPE range matching.

Handles dotted numerics, letter suffixes (OpenSSL 1.0.2k), patch markers (OpenSSH 8.2p1) and common
pre-release tags (1.0rc1 < 1.0). It is deliberately conservative: callers treat a range match on
version evidence alone as *potentially affected*, never as confirmed.
"""
from __future__ import annotations

import re
from functools import cmp_to_key

_TOKEN = re.compile(r"\d+|[a-z]+")
PRE = {"alpha", "a", "beta", "b", "rc", "pre", "preview", "dev", "snapshot", "m"}


def tokens(v: str) -> list[int | str]:
    return [int(t) if t.isdigit() else t for t in _TOKEN.findall(v.lower())]


def compare(a: str, b: str) -> int:
    ta, tb = tokens(a), tokens(b)
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else None
        y = tb[i] if i < len(tb) else None
        if x == y:
            continue
        if x is None:
            return 1 if isinstance(y, str) and y in PRE else -1
        if y is None:
            return -1 if isinstance(x, str) and x in PRE else 1
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            if x in PRE and y not in PRE:
                return -1
            if y in PRE and x not in PRE:
                return 1
            return -1 if x < y else 1
        return -1 if isinstance(x, str) else 1  # alpha sorts before numeric at the same position
    return 0


sort_key = cmp_to_key(compare)


def _set(v: str | None) -> bool:
    return bool(v) and v not in ("*", "-")


def in_range(version: str, *, exact: str | None = None, start_incl: str | None = None, start_excl: str | None = None,
             end_incl: str | None = None, end_excl: str | None = None) -> bool:
    """True when ``version`` satisfies an NVD cpeMatch entry."""
    if _set(exact):
        return compare(version, exact) == 0  # type: ignore[arg-type]
    if not any(_set(x) for x in (start_incl, start_excl, end_incl, end_excl)):
        return True  # entry applies to all versions of the product
    if _set(start_incl) and compare(version, start_incl) < 0:  # type: ignore[arg-type]
        return False
    if _set(start_excl) and compare(version, start_excl) <= 0:  # type: ignore[arg-type]
        return False
    if _set(end_incl) and compare(version, end_incl) > 0:  # type: ignore[arg-type]
        return False
    if _set(end_excl) and compare(version, end_excl) >= 0:  # type: ignore[arg-type]
        return False
    return True


def describe_range(*, exact=None, start_incl=None, start_excl=None, end_incl=None, end_excl=None) -> str:
    if _set(exact):
        return f"= {exact}"
    parts = []
    if _set(start_incl):
        parts.append(f"≥ {start_incl}")
    if _set(start_excl):
        parts.append(f"> {start_excl}")
    if _set(end_incl):
        parts.append(f"≤ {end_incl}")
    if _set(end_excl):
        parts.append(f"< {end_excl}")
    return ", ".join(parts) or "all versions"
