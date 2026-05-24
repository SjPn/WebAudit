"""Cross-role BOLA/IDOR — replay with different session credentials (CyberStrike session map)."""

from __future__ import annotations

import httpx

from app.scanners.auth_helper import apply_auth
from app.scanners.types import ScanFinding
from app.auth.scope import ScopeEnforcer
from app.auth.rate_limiter import RateLimiter
from app.scanners.http_client import ScopedHttpClient


async def _role_fingerprint(
    scope: ScopeEnforcer,
    rate_limiter: RateLimiter,
    base_url: str,
    role: dict,
    scan_id: str,
) -> dict:
    async with ScopedHttpClient(scope, rate_limiter, scan_id=scan_id) as http:
        auth_cfg = {
            "enabled": True,
            "bearer_token": role.get("bearer") or role.get("bearer_token"),
            "cookies": role.get("cookies") or {},
            "username": role.get("username"),
            "password": role.get("password"),
            "login_url": role.get("login_url"),
        }
        await apply_auth(http, auth_cfg, base_url)
        cookies = {}
        headers = {}
        if http._client:
            cookies = {k: v for k, v in http._client.cookies.items()}
            headers = {k: str(v) for k, v in http._client.headers.items()}
        return {"cookies": cookies, "headers": headers, "name": role.get("name") or "role"}


async def check_cross_role_idor(
    scope: ScopeEnforcer,
    rate_limiter: RateLimiter,
    base_url: str,
    endpoints: list,
    auth_roles: list[dict],
    scan_id: str,
) -> list[ScanFinding]:
    if len(auth_roles) < 2:
        return []

    findings: list[ScanFinding] = []
    fingerprints = []
    for role in auth_roles[:4]:
        fingerprints.append(await _role_fingerprint(scope, rate_limiter, base_url, role, scan_id))

    api_eps = [
        ep
        for ep in endpoints[:40]
        if any(
            x in (getattr(ep, "url", "") or "").lower()
            for x in ("/api/", "/user", "/account", "/order", "/profile", "/admin")
        )
    ]

    for ep in api_eps:
        url = getattr(ep, "url", "")
        method = (getattr(ep, "method", "GET") or "GET").upper()
        responses: dict[str, tuple[int, str]] = {}
        for fp in fingerprints:
            try:
                async with httpx.AsyncClient(
                    timeout=30.0,
                    cookies=fp["cookies"],
                    headers=fp["headers"],
                    follow_redirects=True,
                ) as client:
                    r = await client.request(method, url)
                    responses[fp["name"]] = (r.status_code, (r.text or "")[:4000])
            except Exception:
                continue

        if len(responses) < 2:
            continue

        names = list(responses.keys())
        for i, low_name in enumerate(names):
            for high_name in names[i + 1 :]:
                low_st, low_body = responses[low_name]
                high_st, high_body = responses[high_name]
                if low_st == 200 and high_st == 200 and len(low_body) > 150:
                    overlap = len(set(low_body[:400]) & set(high_body[:400])) / max(len(high_body[:400]), 1)
                    if overlap > 0.65:
                        findings.append(
                            ScanFinding(
                                title=f"Cross-role BOLA: {low_name} vs {high_name} on {url[:80]}",
                                category="idor",
                                severity="high",
                                description=(
                                    "Low and high privilege sessions receive comparable responses "
                                    "on the same endpoint — verify object-level authorization."
                                ),
                                evidence={
                                    "url": url,
                                    "roles": [low_name, high_name],
                                    "attack_type": "cross_role_bola",
                                    "overlap_ratio": round(overlap, 2),
                                },
                                reproduction_steps=[
                                    f"{method} {url} with {low_name} session",
                                    f"Repeat with {high_name} session and diff bodies",
                                ],
                                confirmed=False,
                            )
                        )
    return findings
