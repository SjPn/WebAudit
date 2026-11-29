"""Vertical AuthZ: low-privilege session against admin-only paths."""

from __future__ import annotations

import httpx

from app.auth.rate_limiter import RateLimiter
from app.auth.scope import ScopeEnforcer
from app.scanners.auth_helper import apply_auth
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

ADMIN_PATHS = (
    "/admin",
    "/admin/",
    "/administrator",
    "/administrator/",
    "/wp-admin/",
    "/wp-admin/index.php",
    "/management",
    "/management/",
    "/dashboard/admin",
    "/admin/dashboard",
    "/backend",
    "/console",
    "/phpmyadmin/",
    "/security.php",  # DVWA security page — often admin-ish
)

_ADMIN_MARKERS = (
    "admin panel",
    "administration",
    "dashboard",
    "wp-admin",
    "manage users",
    "user management",
    "phpmyadmin",
    "security level",
)


async def _session(
    scope: ScopeEnforcer,
    rate_limiter: RateLimiter,
    base_url: str,
    role: dict,
    scan_id: str,
) -> dict:
    async with ScopedHttpClient(scope, rate_limiter, scan_id=scan_id) as http:
        await apply_auth(
            http,
            {
                "enabled": True,
                "bearer_token": role.get("bearer") or role.get("bearer_token"),
                "cookies": role.get("cookies") or {},
                "username": role.get("username"),
                "password": role.get("password"),
                "login_url": role.get("login_url"),
            },
            base_url,
        )
        cookies, headers = {}, {}
        if http._client:
            cookies = {k: v for k, v in http._client.cookies.items()}
            headers = {k: str(v) for k, v in http._client.headers.items()}
        return {"cookies": cookies, "headers": headers, "name": role.get("name") or "role"}


async def check_vertical_authz(
    scope: ScopeEnforcer,
    rate_limiter: RateLimiter,
    base_url: str,
    auth_roles: list[dict],
    scan_id: str,
) -> list[ScanFinding]:
    """Probe admin paths as the lowest-privilege role (last / non-admin named)."""
    if len(auth_roles) < 2:
        return []

    findings: list[ScanFinding] = []
    # Prefer a role named user/guest/low as attacker; else use last role.
    low = None
    for role in auth_roles:
        n = (role.get("name") or "").lower()
        if any(x in n for x in ("user", "guest", "low", "gordon", "viewer", "member")):
            low = role
            break
    low = low or auth_roles[-1]
    high = auth_roles[0] if auth_roles[0] is not low else auth_roles[1]

    fp = await _session(scope, rate_limiter, base_url, low, scan_id)
    root = base_url.rstrip("/")

    for path in ADMIN_PATHS:
        url = root + path
        try:
            async with httpx.AsyncClient(
                timeout=20.0,
                cookies=fp["cookies"],
                headers=fp["headers"],
                follow_redirects=True,
            ) as client:
                r = await client.get(url)
        except Exception:
            continue
        body = (r.text or "")[:4000]
        bl = body.lower()
        if r.status_code not in (200, 201):
            continue
        if any(x in bl for x in ("login", "sign in", "unauthorized", "forbidden", "access denied")):
            continue
        if not any(m in bl for m in _ADMIN_MARKERS) and len(body) < 200:
            continue
        # Avoid flagging public marketing pages
        if "login.php" in str(r.url).lower() and "logout" not in bl:
            continue
        findings.append(
            ScanFinding(
                title=f"Vertical AuthZ: «{fp['name']}» reached {path}",
                category="idor",
                severity="high",
                description=(
                    f"Lower-privilege role «{fp['name']}» received HTTP {r.status_code} "
                    f"on admin-like path {path} (compare with «{high.get('name')}»)."
                ),
                evidence={
                    "attack_type": "vertical_authz",
                    "url": url,
                    "role": fp["name"],
                    "high_role": high.get("name"),
                    "status": r.status_code,
                    "body_length": len(body),
                    "confirmed": False,
                },
                reproduction_steps=[
                    f"Login as {fp['name']}",
                    f"GET {url}",
                    "Confirm admin UI should be denied for this role",
                ],
                confirmed=False,
            )
        )
    return findings[:15]
