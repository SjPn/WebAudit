"""Cross-role BOLA/IDOR — replay with different session credentials (CyberStrike session map)."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from app.auth.rate_limiter import RateLimiter
from app.auth.scope import ScopeEnforcer
from app.scanners.auth_helper import apply_auth
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

_API_HINTS = (
    "/api/",
    "/user",
    "/account",
    "/order",
    "/profile",
    "/admin",
    "/ticket",
    "/invoice",
    "/message",
    "/customer",
    "/resource",
)
_ID_QUERY_KEYS = ("id", "user_id", "userid", "uid", "account_id", "order_id", "owner_id")
_OBJECT_ID_IN_PATH = re.compile(
    r"/(?:users?|accounts?|orders?|profiles?|tickets?|invoices?|messages?|customers?|resources?)/"
    r"(?:\d+|[0-9a-f]{8}-[0-9a-f-]{36})\b",
    re.I,
)


def _url_has_object_id(url: str) -> bool:
    """True BOLA candidates embed an object id — skip identical shared pages (DVWA menus)."""
    parsed = urlparse(url)
    if _OBJECT_ID_IN_PATH.search(parsed.path or ""):
        return True
    qs = parse_qs(parsed.query)
    for key, vals in qs.items():
        if key.lower() in _ID_QUERY_KEYS and vals and vals[0]:
            return True
    return False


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


def _body_fingerprint(body: str) -> set[str]:
    """Token set for overlap — prefer identifiers over whitespace noise."""
    tokens = re.findall(r"[A-Za-z0-9_@.-]{4,}", body[:1200])
    return set(tokens[:200])


def _overlap_ratio(a: str, b: str) -> float:
    sa, sb = _body_fingerprint(a), _body_fingerprint(b)
    if not sa or not sb:
        # fallback char overlap on short prefix
        return len(set(a[:400]) & set(b[:400])) / max(len(b[:400]), 1)
    inter = len(sa & sb)
    return inter / max(len(sa | sb), 1)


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
        for ep in endpoints[:60]
        if any(x in (getattr(ep, "url", "") or "").lower() for x in _API_HINTS)
    ]
    if not api_eps:
        api_eps = endpoints[:25]

    for ep in api_eps:
        url = getattr(ep, "url", "")
        method = (getattr(ep, "method", "GET") or "GET").upper()
        if not url or method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            continue
        responses: dict[str, tuple[int, str]] = {}
        for fp in fingerprints:
            try:
                async with httpx.AsyncClient(
                    timeout=30.0,
                    cookies=fp["cookies"],
                    headers=fp["headers"],
                    follow_redirects=True,
                ) as client:
                    if method == "GET":
                        r = await client.get(url)
                    else:
                        r = await client.request(method, url)
                    responses[fp["name"]] = (r.status_code, (r.text or "")[:4000])
            except Exception:
                continue

        if len(responses) < 2:
            continue

        names = list(responses.keys())
        # Same HTML shell for two logged-in users is normal on shared lab pages.
        # Only flag overlap when the URL looks object-scoped (id in path/query).
        if _url_has_object_id(url):
            for i, low_name in enumerate(names):
                for high_name in names[i + 1 :]:
                    low_st, low_body = responses[low_name]
                    high_st, high_body = responses[high_name]
                    if low_st == 200 and high_st == 200 and len(low_body) > 150:
                        overlap = _overlap_ratio(low_body, high_body)
                        if overlap > 0.55:
                            findings.append(
                                ScanFinding(
                                    title=f"Cross-role BOLA: {low_name} vs {high_name} on {url[:80]}",
                                    category="idor",
                                    severity="high",
                                    description=(
                                        "Different privilege sessions receive comparable responses "
                                        "on an object-scoped endpoint — verify object-level authorization."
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

        # Query-ID horizontal probe: if URL has id=, try id±1 under each role
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        id_key = next((k for k in qs if k.lower() in _ID_QUERY_KEYS), None)
        if id_key and qs[id_key] and qs[id_key][0].isdigit():
            base_id = int(qs[id_key][0])
            for delta in (1, -1):
                tqs = dict(qs)
                tqs[id_key] = [str(base_id + delta)]
                test_url = urlunparse(parsed._replace(query=urlencode(tqs, doseq=True)))
                for fp in fingerprints:
                    try:
                        async with httpx.AsyncClient(
                            timeout=20.0,
                            cookies=fp["cookies"],
                            headers=fp["headers"],
                            follow_redirects=True,
                        ) as client:
                            r = await client.get(test_url)
                        if r.status_code == 200 and len(r.text or "") > 100:
                            bl = (r.text or "")[:300].lower()
                            if any(x in bl for x in ("login", "unauthorized", "forbidden")):
                                continue
                            findings.append(
                                ScanFinding(
                                    title=f"Horizontal IDOR candidate ({fp['name']}): {id_key}={base_id + delta}",
                                    category="idor",
                                    severity="medium",
                                    description=(
                                        f"Role «{fp['name']}» got HTTP 200 for neighboring object id — "
                                        "confirm ownership checks."
                                    ),
                                    evidence={
                                        "url": test_url,
                                        "role": fp["name"],
                                        "attack_type": "horizontal_id_probe",
                                        "param": id_key,
                                        "value": base_id + delta,
                                        "status": r.status_code,
                                    },
                                    reproduction_steps=[f"GET {test_url} as {fp['name']}"],
                                    confirmed=False,
                                )
                            )
                    except Exception:
                        continue

    # Dedup
    seen: set[str] = set()
    unique: list[ScanFinding] = []
    for f in findings:
        key = f"{f.title}|{f.evidence.get('url')}"
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    return unique[:30]
