"""Fetch OpenAPI/Swagger docs and extract path+param seeds for crawl/fuzz."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin

from app.scanners.http_client import ScopedHttpClient

OPENAPI_CANDIDATES = (
    "/openapi.json",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/v3/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/docs/openapi.json",
    "/api-docs",
)


def extract_openapi_endpoints(spec: dict[str, Any], base_url: str) -> list[dict[str, Any]]:
    """Return synthetic endpoint dicts: url, method, parameters."""
    out: list[dict[str, Any]] = []
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        return out
    servers = spec.get("servers") or []
    server_base = base_url.rstrip("/")
    if servers and isinstance(servers[0], dict) and servers[0].get("url"):
        su = str(servers[0]["url"])
        if su.startswith("http"):
            server_base = su.rstrip("/")
        else:
            server_base = urljoin(base_url.rstrip("/") + "/", su.lstrip("/")).rstrip("/")

    for path, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        for method, meta in methods.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            if not isinstance(meta, dict):
                meta = {}
            params: dict[str, str] = {}
            for p in meta.get("parameters") or []:
                if not isinstance(p, dict):
                    continue
                name = p.get("name")
                if not name:
                    continue
                loc = (p.get("in") or "query").lower()
                if loc in ("query", "path"):
                    params[str(name)] = "1" if "id" in str(name).lower() else "test"
            # Replace {id} style path params
            concrete = str(path)
            for m in re.finditer(r"\{([^}]+)\}", concrete):
                concrete = concrete.replace("{" + m.group(1) + "}", params.get(m.group(1), "1"))
            url = server_base + (concrete if concrete.startswith("/") else "/" + concrete)
            out.append(
                {
                    "url": url,
                    "method": method.upper(),
                    "parameters": params,
                    "forms": [],
                    "source": "openapi",
                }
            )
    return out[:80]


async def discover_openapi_seeds(http: ScopedHttpClient, base_url: str) -> list[dict[str, Any]]:
    seeds: list[dict[str, Any]] = []
    root = base_url.rstrip("/")
    for path in OPENAPI_CANDIDATES:
        url = root + path
        try:
            resp = await http.get(url)
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        ct = (resp.headers.get("content-type") or "").lower()
        text = resp.text or ""
        if "json" not in ct and not text.lstrip().startswith("{"):
            continue
        try:
            spec = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(spec, dict) or "paths" not in spec:
            continue
        seeds.extend(extract_openapi_endpoints(spec, base_url))
        break
    # GraphQL common endpoints as fuzz/AuthZ seeds
    for gpath in ("/graphql", "/api/graphql", "/v1/graphql", "/graphiql"):
        seeds.append(
            {
                "url": root + gpath,
                "method": "POST",
                "parameters": {"query": "{__typename}"},
                "forms": [],
                "source": "graphql_guess",
            }
        )

    # Dedup by method+url
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for s in seeds:
        key = f"{s.get('method')}:{s.get('url')}"
        if key in seen:
            continue
        seen.add(key)
        unique.append(s)
    return unique
