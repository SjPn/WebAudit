"""Parse Postman Collection v2.1 → crawl seed URLs / API endpoints."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin


def _url_from_item(raw: Any, base: str | None = None) -> str | None:
    if isinstance(raw, str):
        u = raw
    elif isinstance(raw, dict):
        if isinstance(raw.get("raw"), str):
            u = raw["raw"]
        elif isinstance(raw.get("host"), list):
            host = ".".join(str(x) for x in raw["host"])
            path = "/".join(str(x) for x in (raw.get("path") or []) if x is not None)
            proto = raw.get("protocol") or "https"
            u = f"{proto}://{host}/{path}".replace(":///", "://")
        else:
            return None
    else:
        return None
    u = u.strip()
    if not u:
        return None
    if base and u.startswith("/"):
        return urljoin(base.rstrip("/") + "/", u.lstrip("/"))
    return u


def _walk(items: list[Any], out: list[dict[str, Any]], base: str | None) -> None:
    for it in items or []:
        if not isinstance(it, dict):
            continue
        if "item" in it:
            _walk(it["item"], out, base)
            continue
        req = it.get("request")
        if not isinstance(req, dict):
            continue
        method = str(req.get("method") or "GET").upper()
        url = _url_from_item(req.get("url"), base)
        if not url:
            continue
        headers = {}
        for h in req.get("header") or []:
            if isinstance(h, dict) and h.get("key"):
                headers[str(h["key"])] = str(h.get("value") or "")
        body = None
        b = req.get("body")
        if isinstance(b, dict) and b.get("mode") == "raw":
            body = b.get("raw")
        out.append(
            {
                "url": url,
                "method": method,
                "headers": headers,
                "body": body,
                "name": it.get("name"),
                "source": "postman",
            }
        )


def parse_postman_collection(
    collection: dict[str, Any],
    *,
    base_url: str | None = None,
) -> dict[str, Any]:
    items = collection.get("item") or []
    endpoints: list[dict[str, Any]] = []
    _walk(items, endpoints, base_url)
    seeds = []
    seen = set()
    for ep in endpoints:
        u = ep["url"]
        if u not in seen:
            seen.add(u)
            seeds.append(u)
    return {
        "endpoints": endpoints,
        "crawl_seed_urls": seeds[:200],
        "count": len(endpoints),
        "summary_ru": f"Импортировано {len(endpoints)} запросов Postman → {len(seeds)} сидов",
    }
