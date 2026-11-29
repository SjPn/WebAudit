"""Vertical privilege escalation — admin paths with low-privilege session."""

from __future__ import annotations

from difflib import SequenceMatcher
from urllib.parse import urljoin

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

ADMIN_PATHS = (
    "/admin",
    "/admin/",
    "/api/admin",
    "/api/v1/admin",
    "/dashboard/admin",
    "/manage",
    "/management",
    "/internal",
    "/api/internal",
    "/api/users",
    "/api/v1/users",
    "/settings",
    "/api/settings",
)

DENY_MARKERS = (
    "login",
    "sign in",
    "unauthorized",
    "forbidden",
    "access denied",
    "not authorized",
    "401",
    "403",
    "вход",
    "авториз",
)
ALLOW_MARKERS = (
    "dashboard",
    "admin panel",
    "users list",
    "delete user",
    "configuration",
    "wp-admin",
    "crud",
    "logout",
    "панель адміністратора",
    "панель администратора",
)
SOFT_404_MARKERS = ("not found", "404", "page does not exist", "не знайдено", "не найдено")


def _looks_like_homepage(candidate: str, baseline: str) -> bool:
    if not candidate or not baseline:
        return False
    a, b = candidate[:4000], baseline[:4000]
    if abs(len(a) - len(b)) < 80 and SequenceMatcher(None, a, b).ratio() > 0.92:
        return True
    return False


async def check_vertical_auth_bypass(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
) -> list[ScanFinding]:
    """Require admin markers or JSON privilege signals — not bare HTTP 200."""
    findings: list[ScanFinding] = []
    tested: set[str] = set()

    try:
        home = await http.get(base_url)
        home_body = (home.text or "").lower()
    except Exception:
        home_body = ""

    candidate_urls = {urljoin(base_url.rstrip("/") + "/", p.lstrip("/")) for p in ADMIN_PATHS}
    for ep in endpoints:
        u = getattr(ep, "url", "") or ""
        ul = u.lower()
        if any(x in ul for x in ("/admin", "/manage", "/internal", "/settings")):
            candidate_urls.add(u.split("?")[0])

    for url in list(candidate_urls)[:20]:
        if url in tested:
            continue
        tested.add(url)
        try:
            resp = await http.get(url)
        except Exception:
            continue

        body = resp.text or ""
        body_l = body.lower()[:8000]
        if resp.status_code not in (200, 201):
            continue
        if any(m in body_l for m in DENY_MARKERS):
            continue
        if any(m in body_l for m in SOFT_404_MARKERS):
            continue
        if _looks_like_homepage(body_l, home_body):
            continue

        ct = (resp.headers.get("content-type") or "").lower()
        is_json = "json" in ct or body.strip()[:1] in ("{", "[")
        has_allow = any(m in body_l for m in ALLOW_MARKERS)
        json_priv = is_json and any(
            k in body_l for k in ('"role"', '"admin"', '"users"', '"permissions"', '"is_staff"')
        )

        if not (has_allow or json_priv):
            # Soft signal only — do not raise HIGH on generic CMS HTML
            continue

        severity = "high" if (has_allow or json_priv) else "medium"
        findings.append(
            ScanFinding(
                title=f"Possible authorization bypass: {url}",
                category="auth-bypass",
                severity=severity,
                description=(
                    "Privileged path returned HTTP 200 with admin/JSON privilege indicators "
                    "and no denial page. Verify with a low-privilege session."
                ),
                evidence={
                    "attack_type": "vertical_auth_bypass",
                    "url": url,
                    "status": resp.status_code,
                    "gate": "admin_markers_or_json",
                    "confirmed": False,
                    "allow_markers": has_allow,
                    "json_privilege_hints": json_priv,
                    "proof": "Admin/privilege markers present without deny page",
                },
                reproduction_steps=[
                    f"GET {url} with low-privilege credentials",
                    "Compare response to unauthenticated baseline",
                ],
                confirmed=False,
            )
        )

    return findings
