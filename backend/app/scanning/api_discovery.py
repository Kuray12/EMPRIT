"""API discovery and unauthenticated API security assessment (spec 7.4).

Discovery: OpenAPI/Swagger documents at well-known paths, GraphQL endpoints, SOAP WSDLs, public
Postman collections, and API paths referenced by same-origin JavaScript (shadow / undocumented APIs).

Assessment (no credentials, GET/POST-introspection only): authentication enforcement on documented
operations, GraphQL introspection, rate-limit signalling, legacy versions still reachable, and
unauthenticated responses that contain personal data patterns (counts only — no data stored).

Object-level authorisation (BOLA) and business-logic testing require authorised test accounts and
are deliberately not performed.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from .checks import HttpResult, Observation, fetch, origin
from .exposure import Throttle

SPEC_PATHS = ["/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api-docs", "/swagger/v1/swagger.json",
              "/api/swagger.json", "/api/openapi.json", "/openapi.yaml", "/swagger.yaml"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql"]
WSDL_PATHS = ["/services?wsdl", "/ws?wsdl", "/service.asmx?WSDL", "/soap?wsdl"]
POSTMAN_PATHS = ["/postman_collection.json", "/api/postman_collection.json", "/collection.json"]
JS_API = re.compile(r"""["'`](/(?:api|rest|graphql|v[1-9])(?:/[A-Za-z0-9_\-.{}:]*)*)["'`?]""")
SCRIPT_SRC = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
EMAIL = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE = re.compile(rb"\+?\d[\d\s().-]{8,}\d")
VERSION_SEG = re.compile(r"/v(\d+)(?:/|$)")
MAX_PROBES = 40


@dataclass
class ApiFound:
    base: str                    # API asset value (origin + base path, or the GraphQL / WSDL URL)
    type: str                    # rest | graphql | soap
    spec_url: str | None = None
    title: str | None = None
    version: str | None = None
    security_schemes: list[str] = field(default_factory=list)
    endpoints: list[dict] = field(default_factory=list)   # {method, path, source, documented, auth_required, status}
    introspection: bool | None = None

    def attrs(self) -> dict:
        documented = sum(1 for e in self.endpoints if e["documented"])
        return {"api_type": self.type, "spec_url": self.spec_url, "title": self.title, "api_version": self.version,
                "security_schemes": self.security_schemes, "endpoints": len(self.endpoints), "documented": documented,
                "undocumented": len(self.endpoints) - documented, "introspection": self.introspection}


def _json(r: HttpResult | None) -> dict | list | None:
    if r is None or r.status != 200:
        return None
    try:
        return json.loads(r.body.decode("utf-8", "replace"))
    except ValueError:
        return None


def _yaml(r: HttpResult | None) -> dict | None:
    if r is None or r.status != 200 or b"openapi:" not in r.body[:2000] and b"swagger:" not in r.body[:2000]:
        return None
    try:
        import yaml

        doc = yaml.safe_load(r.body.decode("utf-8", "replace"))
        return doc if isinstance(doc, dict) else None
    except Exception:  # noqa: BLE001
        return None


def parse_openapi(doc: dict) -> tuple[str, list[dict], list[str], str | None, str | None]:
    """Return (base_path, operations, security scheme names, title, version)."""
    base = ""
    if doc.get("swagger"):
        base = (doc.get("basePath") or "").rstrip("/")
        schemes = list((doc.get("securityDefinitions") or {}).keys())
    else:
        servers = doc.get("servers") or []
        if servers and isinstance(servers[0], dict):
            base = urlparse(servers[0].get("url") or "").path.rstrip("/")
        schemes = list(((doc.get("components") or {}).get("securitySchemes") or {}).keys())
    global_sec = doc.get("security")
    ops = []
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options") or not isinstance(op, dict):
                continue
            sec = op.get("security", global_sec)
            ops.append({"method": method.upper(), "path": f"{base}{path}"[:600], "requires_auth": bool(sec) and sec != [{}],
                        "deprecated": bool(op.get("deprecated"))})
    info = doc.get("info") or {}
    return base or "", ops[:1000], schemes, info.get("title"), info.get("version")


def discover_and_assess(scheme: str, host: str, ip: str, port: int, throttle: Throttle,
                        should_cancel: Callable[[], bool], allow_host: Callable[[str], bool]) -> tuple[list[Observation], list[ApiFound]]:
    loc = origin(scheme, host, port)
    obs: list[Observation] = []
    apis: list[ApiFound] = []

    def get(path: str, **kw) -> HttpResult | None:
        throttle.wait()
        return fetch(scheme, host, ip, port, path, timeout=8, **kw)

    def add(rule: str, location: str, failed: bool, ev: dict, kind: str = "api", value: str | None = None) -> None:
        obs.append(Observation(rule, kind, value or location, location, "fail" if failed else "pass", ev, "api"))

    # ---- OpenAPI / Swagger
    spec_api: ApiFound | None = None
    for path in SPEC_PATHS:
        if should_cancel():
            return obs, apis
        r = get(path)
        doc = _json(r) if not path.endswith(".yaml") else _yaml(r)
        if isinstance(doc, dict) and (doc.get("openapi") or doc.get("swagger")) and isinstance(doc.get("paths"), dict):
            base, ops, schemes, title, version = parse_openapi(doc)
            spec_api = ApiFound(f"{loc}{base}" if base else f"{loc}/", "rest", f"{loc}{path}", title, version, schemes)
            for op in ops:
                spec_api.endpoints.append({"method": op["method"], "path": op["path"], "source": "spec", "documented": True,
                                           "auth_required": None, "status": None, "spec_requires_auth": op["requires_auth"],
                                           "deprecated": op["deprecated"]})
            add("api.spec_public", f"{loc}{path}", True, {"url": f"{loc}{path}", "title": title, "version": version,
                                                         "operations": len(ops), "security_schemes": schemes}, value=spec_api.base)
            break

    # ---- JavaScript-referenced paths (same origin scripts only)
    js_paths: set[str] = set()
    root = get("/")
    if root is not None and root.status == 200 and b"<script" in root.body[:65536].lower():
        html = root.body.decode("utf-8", "replace")
        js_paths |= set(JS_API.findall(html))
        for src in SCRIPT_SRC.findall(html)[:8]:
            url = urljoin(f"{loc}/", src)
            u = urlparse(url)
            if u.hostname != host or u.scheme != scheme:
                continue
            r = get(u.path + (f"?{u.query}" if u.query else ""))
            if r is not None and r.status == 200:
                js_paths |= set(JS_API.findall(r.body[:1_000_000].decode("utf-8", "replace")))
    js_paths = {p for p in js_paths if len(p) < 300 and "{" not in p}

    rest = spec_api
    if rest is None and js_paths:
        rest = ApiFound(f"{loc}/api" if any(p.startswith("/api") for p in js_paths) else f"{loc}/", "rest")
    if rest is not None:
        documented = {e["path"] for e in rest.endpoints}
        for p in sorted(js_paths)[:200]:
            if p not in documented:
                rest.endpoints.append({"method": "GET", "path": p, "source": "javascript", "documented": False,
                                       "auth_required": None, "status": None, "spec_requires_auth": None, "deprecated": False})
        # probe GET operations without path parameters (bounded)
        probes = [e for e in rest.endpoints if e["method"] == "GET" and "{" not in e["path"]][:MAX_PROBES]
        rate_headers_seen = False
        unauth_with_pii = []
        for e in probes:
            if should_cancel():
                break
            r = get(e["path"], headers={"Accept": "application/json"})
            if r is None:
                continue
            e["status"] = r.status
            if r.status in (401, 403):
                e["auth_required"] = True
            elif 200 <= r.status < 300:
                e["auth_required"] = False
                ctype = (r.header("content-type") or "").lower()
                if "json" in ctype:
                    emails, phones = len(EMAIL.findall(r.body[:65536])), len(PHONE.findall(r.body[:65536]))
                    if emails + phones >= 3:
                        unauth_with_pii.append({"path": e["path"], "email_like": emails, "phone_like": phones})
            if any(h.lower().startswith(("ratelimit", "x-ratelimit", "x-rate-limit", "retry-after")) for h, _ in r.headers):
                rate_headers_seen = True
            if e.get("spec_requires_auth") and e["auth_required"] is False:
                add("api.auth_not_enforced", f"{loc}{e['path']}", True,
                    {"method": "GET", "url": f"{loc}{e['path']}", "status": r.status, "documented_security": True,
                     "content_type": r.header("content-type")}, value=rest.base)
            elif e.get("spec_requires_auth") and e["auth_required"] is True:
                add("api.auth_not_enforced", f"{loc}{e['path']}", False,
                    {"method": "GET", "url": f"{loc}{e['path']}", "status": r.status}, value=rest.base)
        if probes:
            add("api.no_rate_limit_headers", rest.base, not rate_headers_seen,
                {"probed_operations": len([p for p in probes if p["status"] is not None]), "rate_limit_headers_seen": rate_headers_seen})
            add("api.sensitive_data_unauth", rest.base, bool(unauth_with_pii),
                {"responses": unauth_with_pii[:10], "note": "Pattern counts only; response data was not stored."})
        undocumented = [e["path"] for e in rest.endpoints if not e["documented"]]
        if spec_api is not None:
            add("api.undocumented_endpoints", rest.base, bool(undocumented),
                {"undocumented_count": len(undocumented), "examples": undocumented[:15], "spec_url": spec_api.spec_url})
        versions_live: dict[int, int] = {}
        for e in rest.endpoints:
            m = VERSION_SEG.search(e["path"])
            if m and e["status"] is not None and e["status"] != 404:
                versions_live[int(m.group(1))] = versions_live.get(int(m.group(1)), 0) + 1
        if len(versions_live) >= 2:
            add("api.legacy_version_exposed", rest.base, True,
                {"versions_reachable": sorted(f"v{v}" for v in versions_live), "oldest": f"v{min(versions_live)}"})
        apis.append(rest)

    # ---- GraphQL
    for path in GRAPHQL_PATHS:
        if should_cancel():
            break
        r = get(path, method="POST", headers={"Content-Type": "application/json"},
                content=b'{"query":"query { __typename }"}')
        doc = _json(r)
        if not (isinstance(doc, dict) and isinstance(doc.get("data"), dict) and "__typename" in json.dumps(doc)[:2000]):
            continue
        gql = ApiFound(f"{loc}{path}", "graphql")
        intro = get(path, method="POST", headers={"Content-Type": "application/json"},
                    content=b'{"query":"query { __schema { queryType { name } } }"}')
        idoc = _json(intro)
        gql.introspection = bool(isinstance(idoc, dict) and isinstance(idoc.get("data"), dict) and "__schema" in idoc["data"])
        gql.endpoints.append({"method": "POST", "path": path, "source": "graphql", "documented": True,
                              "auth_required": False, "status": r.status if r else None})
        add("api.graphql_introspection", f"{loc}{path}", gql.introspection, {"url": f"{loc}{path}", "introspection_enabled": gql.introspection},
            value=gql.base)
        apis.append(gql)
        break

    # ---- SOAP / WSDL and Postman collections
    for path in WSDL_PATHS:
        if should_cancel():
            break
        r = get(path)
        if r is not None and r.status == 200 and b"definitions" in r.body[:4096] and b"wsdl" in r.body[:4096].lower():
            soap = ApiFound(f"{loc}{path.split('?')[0]}", "soap", f"{loc}{path}")
            soap.endpoints.append({"method": "POST", "path": path.split("?")[0], "source": "wsdl", "documented": True,
                                   "auth_required": None, "status": r.status})
            add("api.wsdl_public", f"{loc}{path}", True, {"url": f"{loc}{path}"}, value=soap.base)
            apis.append(soap)
            break
    for path in POSTMAN_PATHS:
        r = get(path)
        doc = _json(r)
        if isinstance(doc, dict) and isinstance(doc.get("info"), dict) and ("_postman_id" in doc["info"] or "schema" in doc["info"]):
            items = len(doc.get("item") or [])
            has_auth = "auth" in json.dumps(doc)[:200000]
            add("api.postman_public", f"{loc}{path}", True, {"url": f"{loc}{path}", "collection": doc["info"].get("name"),
                                                            "top_level_items": items, "contains_auth_blocks": has_auth,
                                                            "note": "Collection content was not stored."}, kind="web", value=loc)
            break
    return obs, apis
