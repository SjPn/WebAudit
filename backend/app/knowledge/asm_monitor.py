"""Continuous ASM-lite: health diffs + alert payload + subdomain hints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse


def health_diff(prev: dict[str, Any] | None, curr: dict[str, Any]) -> dict[str, Any]:
    prev = prev or {}
    ph = int(prev.get("health_score") or prev.get("score") or 0)
    ch = int(curr.get("health_score") or curr.get("score") or 0)
    delta = ch - ph
    new_crit = int((curr.get("by_severity") or {}).get("critical") or 0) - int(
        (prev.get("by_severity") or {}).get("critical") or 0
    )
    return {
        "health_before": ph,
        "health_after": ch,
        "delta": delta,
        "critical_delta": new_crit,
        "regressed": delta < -5 or new_crit > 0,
        "improved": delta >= 5 and new_crit <= 0,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def build_alert_message(target_name: str, url: str, diff: dict[str, Any], health: dict[str, Any]) -> str:
    flag = "⚠️ REGRESSION" if diff.get("regressed") else ("✅ improved" if diff.get("improved") else "ℹ️ stable")
    return (
        f"{flag} | {target_name}\n"
        f"{url}\n"
        f"Health {diff.get('health_before')} → {diff.get('health_after')} (Δ{diff.get('delta')})\n"
        f"{health.get('headline_ru') or health.get('summary_ru') or ''}"
    )


async def discover_subdomains_crtsh(domain: str, *, limit: int = 40) -> list[str]:
    """Passive subdomain discovery via crt.sh (best-effort)."""
    import httpx

    domain = domain.strip().lower().lstrip("*.")
    if not domain or "." not in domain:
        return []
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=25.0) as client:
            r = await client.get(url)
            if r.status_code >= 400:
                return []
            data = r.json()
    except Exception:
        return []
    names: set[str] = set()
    for row in data if isinstance(data, list) else []:
        nv = str(row.get("name_value") or "")
        for part in nv.split("\n"):
            p = part.strip().lower().lstrip("*.")
            if p.endswith(domain) and p != domain:
                names.add(p)
        if len(names) >= limit:
            break
    return sorted(names)[:limit]


def host_from_url(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""
