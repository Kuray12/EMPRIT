"""Carefully scoped UDP checks (spec 7.2). Each check sends exactly one protocol-valid request:

* DNS  (53)  : one recursive query for a well-known external name → detects open resolvers.
* NTP  (123) : one standard client (mode 3) packet → service presence only. No monlist/control queries.
* SNMP (161) : one SNMPv3 engine-discovery request (RFC 3414) → presence only. No community strings,
               no credentials, nothing that could change device state.

UDP silence is ambiguous (closed vs filtered) and is treated as inconclusive. An ICMP
port-unreachable (surfaced as ConnectionRefusedError on a connected socket) is positive evidence
that the port is closed and may resolve an earlier finding.
"""
from __future__ import annotations

import socket

from .checks import Observation

NTP_CLIENT = b"\x23" + b"\x00" * 47  # LI=0, VN=4, Mode=3
SNMPV3_DISCOVERY = bytes.fromhex(
    "303a020103300f02024a69020300ffe30401040201030410300e0400020100020100040004000400"
    "301204000400a00c020237f00201000201003000"
)
RESOLVER_TEST_NAME = "www.example.com"


def udp_exchange(ip: str, port: int, payload: bytes, timeout: float = 2.5) -> tuple[str, bytes | None]:
    """Return ("response", data) | ("closed", None) | ("silent", None)."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((ip, port))
            s.send(payload)
            return "response", s.recv(4096)
        except ConnectionRefusedError:
            return "closed", None
        except (TimeoutError, socket.timeout, OSError):
            return "silent", None


def _closed(rule: str, ip: str, port: int, request: str) -> Observation:
    loc = f"{ip}:{port}/udp"
    return Observation(rule, "ip", ip, loc, "pass",
                       {"ip": ip, "port": port, "protocol": "udp", "request": request, "state": "closed (ICMP port unreachable)"}, "network")


def check_dns(ip: str) -> tuple[list[Observation], bool]:
    import dns.flags
    import dns.message
    import dns.rcode

    req = f"{RESOLVER_TEST_NAME} A (recursion desired)"
    q = dns.message.make_query(RESOLVER_TEST_NAME, "A")
    state, data = udp_exchange(ip, 53, q.to_wire())
    if state == "closed":
        return [_closed("net.open_resolver", ip, 53, req)], False
    if state != "response" or not data:
        return [], False
    try:
        resp = dns.message.from_wire(data)
    except Exception:  # noqa: BLE001 - not DNS: inconclusive
        return [], False
    recursion = bool(resp.flags & dns.flags.RA) and resp.rcode() == dns.rcode.NOERROR and len(resp.answer) > 0
    loc = f"{ip}:53/udp"
    ev = {"ip": ip, "port": 53, "protocol": "udp", "query": req, "rcode": dns.rcode.to_text(resp.rcode()),
          "recursion_available": bool(resp.flags & dns.flags.RA), "answers": len(resp.answer)}
    return [Observation("net.open_resolver", "service", loc, loc, "fail" if recursion else "pass", ev, "network")], True


def check_ntp(ip: str) -> tuple[list[Observation], bool]:
    req = "NTPv4 client request (mode 3)"
    state, data = udp_exchange(ip, 123, NTP_CLIENT)
    if state == "closed":
        return [_closed("net.ntp_exposed", ip, 123, req)], False
    if state != "response" or not data or len(data) < 48 or (data[0] & 0x07) != 4:
        return [], False
    loc = f"{ip}:123/udp"
    return [Observation("net.ntp_exposed", "service", loc, loc, "fail",
                        {"ip": ip, "port": 123, "protocol": "udp", "request": req, "stratum": data[1]}, "network")], True


def check_snmp(ip: str) -> tuple[list[Observation], bool]:
    req = "SNMPv3 engine discovery (no credentials)"
    state, data = udp_exchange(ip, 161, SNMPV3_DISCOVERY)
    if state == "closed":
        return [_closed("net.snmp_exposed", ip, 161, req)], False
    if state != "response" or not data or data[:1] != b"\x30":
        return [], False
    loc = f"{ip}:161/udp"
    return [Observation("net.snmp_exposed", "service", loc, loc, "fail",
                        {"ip": ip, "port": 161, "protocol": "udp", "request": req, "response_bytes": len(data)}, "network")], True


def audit_udp(ip: str) -> tuple[list[Observation], list[int]]:
    obs: list[Observation] = []
    open_ports: list[int] = []
    for port, fn in ((53, check_dns), (123, check_ntp), (161, check_snmp)):
        o, present = fn(ip)
        obs += o
        if present:
            open_ports.append(port)
    return obs, open_ports
