"""Security headers and cookie flag analysis."""

import re

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

SECURE_COOKIE_RE = re.compile(r"(?i)(secure|httponly|samesite)")


async def check_security_headers(
    http: ScopedHttpClient, base_url: str
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    try:
        resp = await http.get(base_url)
    except Exception:
        return findings

    headers = {k.lower(): v for k, v in resp.headers.items()}
    set_cookie = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
    if not set_cookie and headers.get("set-cookie"):
        set_cookie = [headers["set-cookie"]]

    if "strict-transport-security" not in headers:
        findings.append(
            ScanFinding(
                title="Missing HSTS header",
                category="security-headers",
                severity="medium",
                description="Strict-Transport-Security is not set on the base response.",
                evidence={"url": base_url, "header": "Strict-Transport-Security"},
            )
        )

    if "content-security-policy" not in headers and "content-security-policy-report-only" not in headers:
        findings.append(
            ScanFinding(
                title="Missing Content-Security-Policy",
                category="security-headers",
                severity="low",
                description="No CSP header detected; XSS impact may be higher.",
                evidence={"url": base_url},
            )
        )

    if headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(
            ScanFinding(
                title="Missing or weak X-Content-Type-Options",
                category="security-headers",
                severity="low",
                description="X-Content-Type-Options should be 'nosniff'.",
                evidence={"url": base_url, "value": headers.get("x-content-type-options")},
            )
        )

    for raw in set_cookie:
        cookie = str(raw)
        if "session" in cookie.lower() or "auth" in cookie.lower() or "token" in cookie.lower():
            flags = SECURE_COOKIE_RE.findall(cookie)
            missing = []
            if "secure" not in cookie.lower():
                missing.append("Secure")
            if "httponly" not in cookie.lower():
                missing.append("HttpOnly")
            if "samesite" not in cookie.lower():
                missing.append("SameSite")
            if missing:
                findings.append(
                    ScanFinding(
                        title="Session cookie missing security flags",
                        category="insecure-cookie",
                        severity="medium",
                        description=f"Cookie may lack: {', '.join(missing)}",
                        evidence={"cookie_preview": cookie[:120], "missing": missing},
                    )
                )

    return findings
