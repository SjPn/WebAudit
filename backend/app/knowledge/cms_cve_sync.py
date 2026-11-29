"""Refresh local CMS CVE hygiene catalog (WordPress.org API best-effort)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from app.logging_config import get_logger

logger = get_logger(__name__)

CATALOG_PATHS = [
    Path(__file__).resolve().parents[3] / "data" / "knowledge" / "cms_cve_catalog.json",
    Path(__file__).resolve().parents[2] / "data" / "knowledge" / "cms_cve_catalog.json",
]


def _catalog_path() -> Path:
    for p in CATALOG_PATHS:
        if p.parent.is_dir():
            return p
    return CATALOG_PATHS[0]


def load_catalog() -> dict[str, Any]:
    p = _catalog_path()
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    return {}


def save_catalog(data: dict[str, Any]) -> Path:
    p = _catalog_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return p


async def sync_wordpress_plugins(plugins: list[str] | None = None) -> dict[str, Any]:
    """Pull latest stable versions from WordPress.org plugin API into catalog."""
    cat = load_catalog()
    wp = dict(cat.get("wordpress") or {})
    plug = dict(wp.get("plugins") or {})
    names = plugins or list(plug.keys()) or [
        "woocommerce",
        "elementor",
        "contact-form-7",
        "wordpress-seo",
        "wordfence",
    ]
    updated = 0
    async with httpx.AsyncClient(timeout=20.0) as client:
        for slug in names:
            try:
                r = await client.get(
                    f"https://api.wordpress.org/plugins/info/1.2/",
                    params={"action": "plugin_information", "slug": slug},
                )
                if r.status_code >= 400:
                    continue
                data = r.json()
                ver = str(data.get("version") or "")
                if not ver:
                    continue
                prev = dict(plug.get(slug) or {})
                prev["min_safe"] = ver
                prev["cve_note"] = prev.get("cve_note") or f"Synced from wordpress.org ({ver})"
                prev["synced_from"] = "wordpress.org"
                plug[slug] = prev
                updated += 1
            except Exception as exc:
                logger.warning("cms_sync_plugin_failed", slug=slug, error=str(exc))

    # Core version from offers API
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            r = await client.get("https://api.wordpress.org/core/version-check/1.7/")
            offers = (r.json() or {}).get("offers") or []
            if offers:
                current = str(offers[0].get("version") or "")
                if current:
                    wp["core_min_safe"] = current
                    updated += 1
    except Exception as exc:
        logger.warning("cms_sync_core_failed", error=str(exc))

    wp["plugins"] = plug
    cat["wordpress"] = wp
    path = save_catalog(cat)
    # Invalidate scanner cache
    try:
        from app.scanners import cms_cve

        cms_cve._CATALOG = None
    except Exception:
        pass
    return {"updated": updated, "path": str(path), "plugins": list(plug.keys())}
