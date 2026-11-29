"""Coverage map: what URLs/forms/API seeds were actually reached."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse


def build_coverage_map(
    *,
    endpoints: list[Any] | None = None,
    config: dict[str, Any] | None = None,
    findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Summarize crawl/API surface vs seeds and tested attack classes."""
    cfg = config or {}
    eps = endpoints or []
    findings = findings or []

    urls: list[str] = []
    forms = 0
    methods: dict[str, int] = {}
    api_ish = 0
    openapi_seeded = 0

    for ep in eps:
        if isinstance(ep, dict):
            url = str(ep.get("url") or "")
            method = str(ep.get("method") or "GET").upper()
            forms_list = ep.get("forms") or []
            source = str(ep.get("source") or "")
            params = ep.get("parameters") or {}
        else:
            url = str(getattr(ep, "url", "") or "")
            method = str(getattr(ep, "method", "GET") or "GET").upper()
            forms_list = getattr(ep, "forms", None) or []
            source = ""
            params = getattr(ep, "parameters", None) or {}
        if not url:
            continue
        urls.append(url)
        methods[method] = methods.get(method, 0) + 1
        forms += len(forms_list) if isinstance(forms_list, list) else 0
        path = urlparse(url).path.lower()
        if "/api" in path or path.endswith(".json") or "graphql" in path:
            api_ish += 1
        if "openapi" in source or "swagger" in source or "graphql" in source:
            openapi_seeded += 1

    seeds = list(cfg.get("crawl_seed_urls") or cfg.get("retest_urls") or [])
    seed_hit = 0
    for s in seeds:
        sl = str(s).lower()
        if any(sl in u.lower() or u.lower().endswith(sl.lstrip("/")) for u in urls):
            seed_hit += 1

    tested_classes: set[str] = set()
    for f in findings:
        cat = str(f.get("category") or "").lower()
        at = str((f.get("evidence") or {}).get("attack_type") or "").lower()
        if cat:
            tested_classes.add(cat)
        if at:
            tested_classes.add(at.split("_")[0])

    unique_urls = sorted(set(urls))
    spa = cfg.get("spa_surface") if isinstance(cfg.get("spa_surface"), dict) else {}
    spa_xhr = int(spa.get("xhr_count") or 0)
    spa_routes = len(spa.get("client_routes") or [])

    return {
        "urls_reached": len(unique_urls),
        "endpoints_total": len(eps),
        "forms_found": forms,
        "api_like_endpoints": api_ish,
        "openapi_graphql_seeds": openapi_seeded,
        "spa_xhr": spa_xhr,
        "spa_routes": spa_routes,
        "spa_summary": spa.get("summary_ru"),
        "methods": methods,
        "seeds_configured": len(seeds),
        "seeds_reached": seed_hit,
        "seed_coverage_pct": round(100 * seed_hit / len(seeds)) if seeds else None,
        "sample_urls": unique_urls[:25],
        "attack_classes_seen": sorted(tested_classes)[:40],
        "summary_ru": (
            f"Достигнуто URL: {len(unique_urls)}, форм: {forms}, API-подобных: {api_ish}. "
            + (
                f"Сиды: {seed_hit}/{len(seeds)}. "
                if seeds
                else "Сиды не заданы. "
            )
            + (f"SPA XHR: {spa_xhr}, routes: {spa_routes}." if spa_xhr or spa_routes else "")
        ),
    }
