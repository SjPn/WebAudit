"""One-click / guided fix recipes (owner + optional Cloudflare API)."""

from __future__ import annotations

from typing import Any


FIX_RECIPES: dict[str, dict[str, Any]] = {
    "security-headers": {
        "id": "enable_hsts_headers",
        "title_ru": "Включить HSTS и базовые заголовки",
        "cloudflare_action": "set_security_headers",
        "manual_ru": [
            "Cloudflare → SSL/TLS → Edge Certificates → Always Use HTTPS + HSTS",
            "Или nginx: add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
        ],
    },
    "cms-cve": {
        "id": "update_cms_plugins",
        "title_ru": "Обновить CMS / плагины",
        "cloudflare_action": None,
        "manual_ru": [
            "WordPress Admin → Updates → обновить всё",
            "Сделать бэкап до обновления",
        ],
    },
    "auth-bypass": {
        "id": "rotate_admin_password",
        "title_ru": "Сменить пароль администратора",
        "cloudflare_action": None,
        "manual_ru": [
            "Смените пароль admin на 16+ символов",
            "Включите 2FA / limit login",
        ],
    },
    "malware": {
        "id": "malware_cleanup",
        "title_ru": "Очистка malware",
        "cloudflare_action": None,
        "manual_ru": [
            "Изолируйте сайт, смените все пароли",
            "Проверьте uploads и crontab у хостера",
        ],
    },
}


def recipes_for_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for f in findings:
        cat = str(f.get("category") or "").lower()
        key = None
        for k in FIX_RECIPES:
            if k in cat:
                key = k
                break
        if "header" in cat or "clickjack" in cat:
            key = "security-headers"
        if not key or key in seen:
            continue
        seen.add(key)
        out.append({**FIX_RECIPES[key], "related_finding": f.get("title")})
    return out


async def try_apply_cloudflare_headers(zone_id: str | None = None) -> dict[str, Any]:
    """Optional: apply HSTS-related settings if CLOUDFLARE_API_TOKEN + zone configured."""
    from app.config import get_settings

    settings = get_settings()
    token = getattr(settings, "cloudflare_api_token", None)
    zid = zone_id or getattr(settings, "cloudflare_zone_id", None)
    if not token or not zid:
        return {
            "applied": False,
            "reason": "Set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ZONE_ID to auto-apply",
        }
    import httpx

    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    async with httpx.AsyncClient(timeout=20.0) as client:
        # Always Use HTTPS
        r1 = await client.patch(
            f"https://api.cloudflare.com/client/v4/zones/{zid}/settings/always_use_https",
            headers=headers,
            json={"value": "on"},
        )
        r2 = await client.patch(
            f"https://api.cloudflare.com/client/v4/zones/{zid}/settings/security_header",
            headers=headers,
            json={
                "value": {
                    "strict_transport_security": {
                        "enabled": True,
                        "max_age": 31536000,
                        "include_subdomains": True,
                        "nosniff": True,
                    }
                }
            },
        )
    return {
        "applied": r1.status_code < 300 and r2.status_code < 300,
        "always_https_status": r1.status_code,
        "hsts_status": r2.status_code,
        "body1": (r1.text or "")[:300],
        "body2": (r2.text or "")[:300],
    }
