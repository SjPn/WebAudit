"""Business logic probes: race conditions and parameter tampering."""

from __future__ import annotations

import asyncio
import hashlib
from collections import Counter
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

TAMPER_PARAMS = (
    ("price", "-1"),
    ("price", "0.01"),
    ("amount", "-100"),
    ("quantity", "-1"),
    ("discount", "100"),
    ("discount_percent", "100"),
    ("coupon", "FREE100"),
    ("promo_code", "100OFF"),
    ("role", "admin"),
    ("is_admin", "true"),
    ("balance", "999999"),
    ("total", "0"),
    ("limit", "999999"),
)

JSON_PRICE_BODIES = (
    {"price": -1, "total": 0, "quantity": 1},
    {"price": 0.01, "discount": 100, "discount_percent": 100},
    {"amount": -100, "balance": 999999},
    {"role": "admin", "is_admin": True, "price": 0},
)

RACE_PATH_HINTS = (
    "coupon",
    "redeem",
    "checkout",
    "transfer",
    "vote",
    "claim",
    "apply",
    "withdraw",
    "purchase",
    "buy",
    "like",
    "follow",
    "invite",
    "register",
    "confirm",
    "verify",
    "points",
    "gift",
    "promo",
)

# Named race playbooks (path substring → label)
RACE_PLAYBOOKS: tuple[tuple[str, str], ...] = (
    ("coupon", "coupon_redeem"),
    ("redeem", "coupon_redeem"),
    ("transfer", "funds_transfer"),
    ("checkout", "checkout_race"),
    ("vote", "vote_race"),
    ("claim", "claim_race"),
    ("withdraw", "withdraw_race"),
)


async def _parallel_requests(
    http: ScopedHttpClient,
    url: str,
    *,
    method: str = "POST",
    data: dict | None = None,
    n: int = 8,
) -> list[tuple[int, str, str]]:
    """Return list of (status, body_hash, body_prefix)."""
    results: list[tuple[int, str, str]] = []

    async def one() -> None:
        try:
            if method.upper() == "GET":
                r = await http.get(url)
            else:
                r = await http.post(url, data=data or {})
            body = r.text or ""
            h = hashlib.sha256(body[:4000].encode("utf-8", errors="ignore")).hexdigest()[:16]
            results.append((r.status_code, h, body[:200]))
        except Exception:
            results.append((0, "", ""))

    await asyncio.gather(*[one() for _ in range(n)])
    return results


def _race_playbook_for_url(url: str) -> str | None:
    ul = url.lower()
    for hint, name in RACE_PLAYBOOKS:
        if hint in ul:
            return name
    return None


def _race_finding(
    url: str,
    rows: list[tuple[int, str, str]],
    *,
    method: str,
) -> ScanFinding | None:
    ok = [r for r in rows if r[0] in (200, 201, 202, 302)]
    if len(ok) < 3:
        return None
    hashes = [r[1] for r in ok if r[1]]
    uniq = len(set(hashes))
    status_counts = Counter(r[0] for r in rows)
    # Signal: many successes OR divergent bodies among successes (TOCTOU side-effects)
    divergent = uniq >= 2 and len(ok) >= 3
    many_ok = len(ok) >= max(3, len(rows) // 2)
    if not (divergent or many_ok):
        return None
    playbook = _race_playbook_for_url(url)
    title = (
        f"Race playbook «{playbook}»: {url[:80]}"
        if playbook
        else f"Possible race / TOCTOU: {url[:90]}"
    )
    return ScanFinding(
        title=title,
        category="race-condition",
        severity="high",
        description=(
            f"{len(ok)}/{len(rows)} parallel {method}s succeeded"
            + (f"; {uniq} distinct response fingerprints" if divergent else "")
            + " — review idempotency (coupons, transfers, votes, claims)."
        ),
        evidence={
            "attack_type": "race_playbook" if playbook else "race_parallel",
            "playbook": playbook,
            "url": url,
            "method": method,
            "success_count": len(ok),
            "parallel_n": len(rows),
            "unique_body_hashes": uniq,
            "status_counts": dict(status_counts),
            "body_hashes": hashes[:12],
            "confirmed": False,
        },
        reproduction_steps=[
            f"Send {len(rows)}+ parallel {method} requests to {url}",
            "Compare response bodies / side effects for duplicates",
        ],
        confirmed=False,
    )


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
            try:
                base_resp = await http.get(url)
                base_status = base_resp.status_code
                base_body = base_resp.text or ""
            except Exception:
                base_status = None
                base_body = ""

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
                    body = resp.text or ""
                    base_len = len(base_body)
                    diff = abs(len(body) - base_len)
                    meaningful_change = (base_status is None) or (resp.status_code != base_status) or (
                        diff > max(150, int(base_len * 0.15))
                    )
                    if resp.status_code in (200, 201) and meaningful_change and "error" not in body[:300].lower():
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
                                    "baseline_status": base_status,
                                    "baseline_length": base_len,
                                    "length": len(body),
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

    # JSON API price / privilege tamper (checkout-like)
    json_probed = 0
    for ep in endpoints[:40]:
        if json_probed >= (6 if safe_mode else 12):
            break
        url = getattr(ep, "url", "") or ""
        method = (getattr(ep, "method", "POST") or "POST").upper()
        ul = url.lower()
        ct = (getattr(ep, "content_type", "") or "").lower()
        interesting = any(
            h in ul
            for h in (
                "cart",
                "checkout",
                "order",
                "payment",
                "price",
                "coupon",
                "api/",
            )
        ) or "json" in ct
        if not interesting or method == "GET":
            if not interesting:
                continue
            method = "POST"
        for body in JSON_PRICE_BODIES:
            try:
                resp = await http.post(url, json=body)
            except Exception:
                continue
            text = (resp.text or "").lower()
            if resp.status_code not in (200, 201):
                continue
            accepted = any(
                x in text
                for x in (
                    '"price":-1',
                    '"price":0',
                    '"total":0',
                    '"discount":100',
                    '"role":"admin"',
                    '"is_admin":true',
                    "success",
                    "updated",
                )
            )
            if not accepted:
                continue
            json_probed += 1
            findings.append(
                ScanFinding(
                    title=f"JSON price/role tamper accepted on {url[:80]}",
                    category="business-logic",
                    severity="high",
                    description=(
                        "API accepted negative/zero price or admin role fields in JSON — "
                        "verify server-side price calculation and AuthZ."
                    ),
                    evidence={
                        "attack_type": "json_price_tamper",
                        "url": url,
                        "body": body,
                        "status": resp.status_code,
                        "response_preview": (resp.text or "")[:400],
                        "confirmed": False,
                    },
                    reproduction_steps=[f"POST {url} JSON={body}"],
                    confirmed=False,
                )
            )
            break

    # Race / TOCTOU — limited even in safe_mode on strong path hints; fuller when unsafe
    race_n = 4 if safe_mode else 8
    race_limit = 8 if safe_mode else 15
    raced = 0
    for ep in endpoints[:40]:
        if raced >= race_limit:
            break
        full_url = getattr(ep, "url", "") or ""
        url_l = full_url.lower()
        if not any(h in url_l for h in RACE_PATH_HINTS):
            continue
        method = (getattr(ep, "method", "GET") or "GET").upper()
        data = getattr(ep, "parameters", None) or {"test": "1"}
        if not isinstance(data, dict):
            data = {"test": "1"}
        # Prefer POST for state-changing races; allow GET on claim/vote paths
        race_method = "POST" if method in ("POST", "PUT", "PATCH") else (
            "POST" if any(h in url_l for h in ("checkout", "transfer", "redeem", "claim")) else "GET"
        )
        rows = await _parallel_requests(
            http, full_url, method=race_method, data=data if race_method == "POST" else None, n=race_n
        )
        raced += 1
        finding = _race_finding(full_url, rows, method=race_method)
        if finding:
            findings.append(finding)

    return findings
