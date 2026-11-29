"""Workflow / checkout step-skip probes (authorized DAST heuristics)."""

from __future__ import annotations

from urllib.parse import urljoin

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

# Common «skip payment / complete order» path guesses relative to base
WORKFLOW_PATHS = (
    "/order/complete",
    "/orders/complete",
    "/checkout/complete",
    "/checkout/finish",
    "/checkout/success",
    "/payment/skip",
    "/payment/complete",
    "/pay/complete",
    "/cart/checkout/confirm",
    "/api/order/complete",
    "/api/orders/complete",
    "/api/checkout/complete",
    "/api/payment/confirm",
    "/api/v1/orders/complete",
)

SUCCESS_HINTS = (
    "order confirmed",
    "payment successful",
    "thank you for your order",
    "заказ оформлен",
    "оплата прошла",
    '"status":"paid"',
    '"status":"completed"',
    '"paid":true',
)

DENY_HINTS = (
    "unauthorized",
    "forbidden",
    "not allowed",
    "invalid step",
    "complete payment",
    "payment required",
    "cart is empty",
    "login",
)


def _looks_success(status: int, body: str) -> bool:
    if status not in (200, 201, 302):
        return False
    bl = body.lower()
    if any(d in bl for d in DENY_HINTS) and not any(s in bl for s in SUCCESS_HINTS):
        return False
    return any(s in bl for s in SUCCESS_HINTS) or (
        status in (200, 201) and '"order' in bl and ("complete" in bl or "paid" in bl)
    )


async def check_workflow_bypass(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
    *,
    safe_mode: bool = True,
) -> list[ScanFinding]:
    """Probe skip-payment / complete-order paths + similar crawled URLs."""
    findings: list[ScanFinding] = []
    root = base_url.rstrip("/") + "/"
    candidates: list[str] = []

    for path in WORKFLOW_PATHS:
        candidates.append(urljoin(root, path.lstrip("/")))

    for ep in endpoints[:40]:
        u = (getattr(ep, "url", "") or "").lower()
        if any(
            h in u
            for h in (
                "checkout",
                "order/complete",
                "payment/complete",
                "pay/confirm",
                "cart/confirm",
            )
        ):
            candidates.append(getattr(ep, "url"))

    # Dedup
    seen: set[str] = set()
    uniq: list[str] = []
    for u in candidates:
        if u and u not in seen:
            seen.add(u)
            uniq.append(u)

    limit = 8 if safe_mode else 16
    for url in uniq[:limit]:
        for method in ("GET", "POST"):
            try:
                if method == "GET":
                    resp = await http.get(url)
                else:
                    resp = await http.post(
                        url,
                        json={"status": "paid", "paid": True, "skip_payment": True},
                    )
            except Exception:
                continue
            body = resp.text or ""
            if not _looks_success(resp.status_code, body):
                continue
            findings.append(
                ScanFinding(
                    title=f"Possible checkout/workflow bypass: {method} {url[:80]}",
                    category="business-logic",
                    severity="high",
                    description=(
                        "Direct access to complete/confirm order endpoint returned "
                        "success-like markers without an observed payment step — "
                        "verify state machine enforces checkout order."
                    ),
                    evidence={
                        "attack_type": "workflow_bypass",
                        "url": url,
                        "method": method,
                        "status": resp.status_code,
                        "response_preview": body[:400],
                        "confirmed": False,
                    },
                    reproduction_steps=[
                        f"{method} {url} without completing payment",
                        "Check whether order is marked paid/complete",
                    ],
                    confirmed=False,
                )
            )
            break
        if len(findings) >= 4:
            break

    return findings
