"""Business logic probes: race conditions and parameter tampering."""

from __future__ import annotations

import asyncio
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

TAMPER_PARAMS = (
    ("price", "-1"),
    ("amount", "-100"),
    ("quantity", "-1"),
    ("discount", "100"),
    ("coupon", "FREE100"),
    ("role", "admin"),
    ("is_admin", "true"),
    ("balance", "999999"),
)

RACE_PATH_HINTS = ("coupon", "redeem", "checkout", "transfer", "vote", "claim", "apply")


async def _parallel_posts(http: ScopedHttpClient, url: str, data: dict, n: int = 8) -> list[int]:
    statuses: list[int] = []

    async def one() -> None:
        try:
            r = await http.post(url, data=data)
            statuses.append(r.status_code)
        except Exception:
            statuses.append(0)

    await asyncio.gather(*[one() for _ in range(n)])
    return statuses


async def check_business_logic(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
    *,
    safe_mode: bool = True,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []

    # Parameter tampering on forms / APIs with numeric or role fields
    for ep in endpoints[:30]:
        params = getattr(ep, "parameters", None) or {}
        forms = getattr(ep, "forms", None) or []
        method = (getattr(ep, "method", "GET") or "GET").upper()
        url = getattr(ep, "url", "") or ""
        if not url:
            continue

        if method == "GET" and params:
            parsed = urlparse(url)
            q = parse_qs(parsed.query, keep_blank_values=True)
            for pname, pval in TAMPER_PARAMS:
                if pname in q or pname in str(params).lower():
                    tampered = dict(q)
                    tampered[pname] = [pval]
                    new_q = urlencode(tampered, doseq=True)
                    test_url = urlunparse(parsed._replace(query=new_q))
                    try:
                        resp = await http.get(test_url)
                    except Exception:
                        continue
                    if resp.status_code in (200, 201) and "error" not in (resp.text or "")[:300].lower():
                        findings.append(
                            ScanFinding(
                                title=f"Parameter tampering accepted: {pname}={pval}",
                                category="business-logic",
                                severity="medium",
                                description=f"Server accepted tampered {pname} on {url}",
                                evidence={
                                    "attack_type": "mass_assignment_tamper",
                                    "url": test_url,
                                    "param": pname,
                                    "value": pval,
                                    "status": resp.status_code,
                                    "confirmed": False,
                                },
                                reproduction_steps=[f"GET {test_url}"],
                                confirmed=False,
                            )
                        )
                    break

        for form in forms[:3]:
            action = form.get("action") or url
            fields = form.get("fields") or form.get("inputs") or []
            field_names = {f.get("name", "").lower() for f in fields if f.get("name")}
            for pname, pval in TAMPER_PARAMS:
                if pname in field_names:
                    data = {f.get("name"): f.get("value", "") for f in fields if f.get("name")}
                    data[pname] = pval
                    try:
                        resp = await http.post(action, data=data)
                    except Exception:
                        continue
                    if resp.status_code in (200, 201, 302):
                        findings.append(
                            ScanFinding(
                                title=f"Form accepts suspicious {pname} value",
                                category="business-logic",
                                severity="medium",
                                description=f"POST {action} with {pname}={pval}",
                                evidence={
                                    "attack_type": "form_tamper",
                                    "url": action,
                                    "param": pname,
                                    "status": resp.status_code,
                                    "confirmed": False,
                                },
                                reproduction_steps=[f"POST {action} body includes {pname}={pval}"],
                                confirmed=False,
                            )
                        )
                    break

    if safe_mode:
        return findings

    # Race condition probe (CAI PortSwigger-style) on sensitive paths
    for ep in endpoints[:15]:
        url = (getattr(ep, "url", "") or "").lower()
        if not any(h in url for h in RACE_PATH_HINTS):
            continue
        full_url = getattr(ep, "url", "")
        data = getattr(ep, "parameters", None) or {"test": "1"}
        if not isinstance(data, dict):
            data = {"test": "1"}
        statuses = await _parallel_posts(http, full_url, data, n=6)
        ok = sum(1 for s in statuses if s in (200, 201, 302))
        if ok >= 3:
            findings.append(
                ScanFinding(
                    title=f"Possible race condition: {full_url}",
                    category="race-condition",
                    severity="high",
                    description=(
                        f"{ok}/6 parallel POSTs succeeded — review idempotency "
                        "(coupons, transfers, votes)."
                    ),
                    evidence={
                        "attack_type": "race_parallel_post",
                        "url": full_url,
                        "success_count": ok,
                        "statuses": statuses,
                        "confirmed": False,
                    },
                    reproduction_steps=[
                        f"Send 6+ parallel POST requests to {full_url}",
                        "Check for duplicate side effects",
                    ],
                    confirmed=False,
                )
            )

    return findings
