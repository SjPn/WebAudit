"""AuthZ playbooks: capture object IDs as role A, replay as role B (BOLA)."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

import httpx

from app.auth.rate_limiter import RateLimiter
from app.auth.scope import ScopeEnforcer
from app.scanners.auth_helper import apply_auth
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

# Path templates and regex for object IDs in URLs / JSON bodies
_ID_IN_PATH = re.compile(
    r"(/(?:api/)?(?:users?|accounts?|orders?|profiles?|tickets?|docs?|files?|posts?|"
    r"messages?|invoices?|carts?|items?|resources?|customers?)/)"
    r"(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    re.I,
)
_ID_IN_JSON = re.compile(
    r'"(?:id|user_id|userId|account_id|order_id|owner_id|resource_id)"\s*:\s*'
    r'("?)(\d+|[0-9a-f-]{36})\1',
    re.I,
)
_ID_QUERY_KEYS = ("id", "user_id", "userid", "uid", "account_id", "order_id", "owner_id", "resource")

PLAYBOOK_PATHS = (
    "/api/users/{id}",
    "/api/user/{id}",
    "/api/accounts/{id}",
    "/api/orders/{id}",
    "/api/order/{id}",
    "/api/profiles/{id}",
    "/users/{id}",
    "/account/{id}",
    "/profile/{id}",
    "/orders/{id}",
)


async def _session(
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
        cookies: dict = {}
        headers: dict = {}
        if http._client:
            cookies = {k: v for k, v in http._client.cookies.items()}
            headers = {k: str(v) for k, v in http._client.headers.items()}
        return {
            "cookies": cookies,
            "headers": headers,
            "name": role.get("name") or "role",
        }


def _extract_ids(url: str, body: str) -> set[str]:
    ids: set[str] = set()
    for m in _ID_IN_PATH.finditer(url):
        ids.add(m.group(2))
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    for key, vals in qs.items():
        if key.lower() in _ID_QUERY_KEYS:
            for v in vals:
                if v and re.fullmatch(r"\d+|[0-9a-f-]{36}", v, re.I):
                    ids.add(v)
    for m in _ID_IN_JSON.finditer(body[:8000]):
        ids.add(m.group(2))
    return ids


def _swap_id_in_url(url: str, old_id: str, new_id: str) -> str | None:
    if old_id not in url:
        return None
    return url.replace(old_id, new_id, 1)


def _playbook_urls(base_url: str, obj_id: str) -> list[str]:
    root = base_url.rstrip("/")
    return [root + p.format(id=obj_id) for p in PLAYBOOK_PATHS]


async def _request(fp: dict, method: str, url: str) -> tuple[int, str]:
    async with httpx.AsyncClient(
        timeout=25.0,
        cookies=fp["cookies"],
        headers=fp["headers"],
        follow_redirects=True,
    ) as client:
        r = await client.request(method, url)
        return r.status_code, (r.text or "")[:6000]


async def check_authz_playbooks(
    scope: ScopeEnforcer,
    rate_limiter: RateLimiter,
    base_url: str,
    endpoints: list,
    auth_roles: list[dict],
    scan_id: str,
) -> list[ScanFinding]:
    """
    Role A discovers object IDs; role B requests the same objects.
    Finding when B gets 200 with substantial body (possible BOLA).
    """
    if len(auth_roles) < 2:
        return []

    findings: list[ScanFinding] = []
    fps = []
    for role in auth_roles[:4]:
        fps.append(await _session(scope, rate_limiter, base_url, role, scan_id))

    owner = fps[0]
    others = fps[1:]

    # Harvest IDs from owner's view of API-ish endpoints
    harvest_eps = [
        ep
        for ep in endpoints[:50]
        if any(
            x in (getattr(ep, "url", "") or "").lower()
            for x in (
                "/api/",
                "/user",
                "/account",
                "/order",
                "/profile",
                "/admin",
                "/ticket",
                "/invoice",
                "/message",
            )
        )
    ]
    if not harvest_eps:
        harvest_eps = endpoints[:20]

    owner_ids: set[str] = set()
    owner_urls: list[tuple[str, str]] = []  # (method, url) that returned 200

    for ep in harvest_eps:
        url = getattr(ep, "url", "") or ""
        method = (getattr(ep, "method", "GET") or "GET").upper()
        if method not in ("GET", "HEAD") or not url:
            continue
        try:
            st, body = await _request(owner, "GET", url)
        except Exception:
            continue
        if st != 200:
            continue
        owner_urls.append(("GET", url))
        owner_ids |= _extract_ids(url, body)

    # Also try canonical playbook paths with harvested IDs
    for oid in list(owner_ids)[:8]:
        for pu in _playbook_urls(base_url, oid):
            if (pu, ) not in [(u,) for _, u in owner_urls]:
                owner_urls.append(("GET", pu))

    if not owner_ids and not owner_urls:
        return findings

    # For each other role: access owner's object URLs / swap IDs
    tested = 0
    max_tests = 40
    for victim in others:
        for method, url in owner_urls:
            if tested >= max_tests:
                break
            # Direct replay of owner's URL
            try:
                st, body = await _request(victim, method, url)
                tested += 1
            except Exception:
                continue
            if st == 200 and len(body) > 80:
                # Skip login/error pages and shared shells without object IDs
                bl = body[:400].lower()
                if any(x in bl for x in ("login", "sign in", "unauthorized", "forbidden", "access denied")):
                    continue
                has_id = bool(_ID_IN_PATH.search(url)) or any(
                    k.lower() in _ID_QUERY_KEYS for k in parse_qs(urlparse(url).query)
                )
                if not has_id:
                    continue
                findings.append(
                    ScanFinding(
                        title=f"AuthZ playbook: {victim['name']} reads {owner['name']}'s URL",
                        category="idor",
                        severity="high",
                        description=(
                            f"Session «{victim['name']}» received HTTP 200 on an object URL "
                            f"harvested under «{owner['name']}» — possible broken object-level auth."
                        ),
                        evidence={
                            "attack_type": "authz_playbook_replay",
                            "url": url,
                            "owner_role": owner["name"],
                            "attacker_role": victim["name"],
                            "status": st,
                            "body_length": len(body),
                            "confirmed": False,
                        },
                        reproduction_steps=[
                            f"Login as {owner['name']} and note object URL: {url}",
                            f"Replay GET {url} with {victim['name']} session",
                            "Diff responses — data should be denied for wrong owner",
                        ],
                        confirmed=False,
                    )
                )

            # ID swap: if URL embeds an ID, try neighboring IDs
            for oid in list(owner_ids)[:3]:
                if tested >= max_tests:
                    break
                for delta in (1, -1, 2):
                    try:
                        alt = str(int(oid) + delta) if oid.isdigit() else None
                    except ValueError:
                        alt = None
                    if not alt:
                        continue
                    swapped = _swap_id_in_url(url, oid, alt)
                    if not swapped:
                        # try playbook path
                        for pu in _playbook_urls(base_url, alt)[:2]:
                            swapped = pu
                            break
                    if not swapped:
                        continue
                    try:
                        st2, body2 = await _request(victim, "GET", swapped)
                        tested += 1
                    except Exception:
                        continue
                    if st2 == 200 and len(body2) > 80:
                        bl2 = body2[:400].lower()
                        if any(
                            x in bl2
                            for x in ("login", "sign in", "unauthorized", "forbidden")
                        ):
                            continue
                        findings.append(
                            ScanFinding(
                                title=f"AuthZ IDOR: {victim['name']} accessed id={alt}",
                                category="idor",
                                severity="high",
                                description=(
                                    f"Horizontal IDOR candidate: role «{victim['name']}» "
                                    f"got 200 for object id={alt} (derived from {oid})."
                                ),
                                evidence={
                                    "attack_type": "authz_id_swap",
                                    "url": swapped,
                                    "base_id": oid,
                                    "tried_id": alt,
                                    "attacker_role": victim["name"],
                                    "status": st2,
                                    "confirmed": False,
                                },
                                reproduction_steps=[
                                    f"GET {swapped} as {victim['name']}",
                                    "Confirm object belongs to another user",
                                ],
                                confirmed=False,
                            )
                        )
                        break

    # Dedup by URL+role
    seen: set[str] = set()
    unique: list[ScanFinding] = []
    for f in findings:
        key = f"{f.evidence.get('url')}|{f.evidence.get('attacker_role')}|{f.evidence.get('attack_type')}"
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    return unique[:25]
