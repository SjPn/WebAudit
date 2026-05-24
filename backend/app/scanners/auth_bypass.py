"""Vertical privilege escalation — admin paths with low-privilege session."""

from __future__ import annotations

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

DENY_MARKERS = ("login", "sign in", "unauthorized", "forbidden", "access denied", "not authorized")
ALLOW_MARKERS = ("dashboard", "admin panel", "users list", "delete user", "configuration")


async def check_vertical_auth_bypass(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
) -> list[ScanFinding]:
    """3-gate style: baseline GET, compare status/body vs sensitive indicators."""
    findings: list[ScanFinding] = []
    tested: set[str] = set()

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

        body_l = (resp.text or "").lower()[:8000]
        if resp.status_code not in (200, 201):
            continue
        if any(m in body_l for m in DENY_MARKERS):
            continue
        if any(m in body_l for m in ALLOW_MARKERS) or len(body_l) > 500:
            findings.append(
                ScanFinding(
                    title=f"Possible authorization bypass: {url}",
                    category="auth-bypass",
                    severity="high",
                    description=(
                        "Admin or privileged path returned HTTP 200 without obvious denial page. "
                        "Verify with a low-privilege session (CyberStrike 3-gate pattern)."
                    ),
                    evidence={
                        "attack_type": "vertical_auth_bypass",
                        "url": url,
                        "status": resp.status_code,
                        "gate": "baseline_response_200",
                        "confirmed": False,
                        "proof": "Privileged path accessible with current session",
                    },
                    reproduction_steps=[
                        f"GET {url} with low-privilege credentials",
                        "Compare response to unauthenticated baseline",
                    ],
                    confirmed=False,
                )
            )

    return findings
