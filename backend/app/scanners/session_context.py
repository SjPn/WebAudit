"""Multi-role session context (CyberStrike HackBrowser session map)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

from app.scanners.auth_helper import apply_auth
from app.scanners.http_client import ScopedHttpClient

ADMIN_PATHS = ("/admin", "/api/admin", "/dashboard", "/api/users", "/settings")


async def build_session_context(
    http_factory,
    base_url: str,
    auth_roles: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Probe each role against admin/sensitive paths.
    Returns {roles: [{name, reachable_paths, status_codes}], hierarchy_hint}.
    """
    if not auth_roles:
        return {"roles": [], "hierarchy_hint": None}

    context: dict[str, Any] = {"roles": [], "hierarchy_hint": None}
    reach_counts: dict[str, int] = {}

    for role in auth_roles[:5]:
        name = role.get("name") or role.get("role") or "unknown"
        auth_cfg = {
            "enabled": True,
            "bearer_token": role.get("bearer") or role.get("bearer_token"),
            "cookies": role.get("cookies") or {},
            "username": role.get("username"),
            "password": role.get("password"),
            "login_url": role.get("login_url"),
        }
        async with http_factory() as http:
            await apply_auth(http, auth_cfg, base_url)
            reachable: list[str] = []
            codes: dict[str, int] = {}
            for path in ADMIN_PATHS:
                url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
                try:
                    resp = await http.get(url)
                except Exception:
                    continue
                codes[path] = resp.status_code
                if resp.status_code in (200, 201) and len(resp.text or "") > 100:
                    body_l = (resp.text or "").lower()
                    if "login" not in body_l[:500] or "dashboard" in body_l:
                        reachable.append(path)
            reach_counts[name] = len(reachable)
            context["roles"].append(
                {
                    "name": name,
                    "reachable_paths": reachable,
                    "status_codes": codes,
                }
            )

    if reach_counts:
        sorted_roles = sorted(reach_counts.items(), key=lambda x: -x[1])
        if len(sorted_roles) >= 2 and sorted_roles[0][1] > sorted_roles[-1][1]:
            context["hierarchy_hint"] = {
                "highest_privilege": sorted_roles[0][0],
                "lowest_privilege": sorted_roles[-1][0],
            }

    return context
