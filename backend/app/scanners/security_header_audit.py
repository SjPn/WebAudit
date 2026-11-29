"""Per-header audit steps for scan activity feed (secure + missing)."""

from app.scanners.activity_detail import activity_detail
from app.scanners.http_client import ScopedHttpClient


async def collect_security_header_activities(
    http: ScopedHttpClient, base_url: str
) -> list[dict]:
    """Return activity detail dicts for each header/cookie check (not findings)."""
    activities: list[dict] = []
    try:
        resp = await http.get(base_url)
    except Exception as exc:
        activities.append(
            activity_detail(
                module="security",
                step="Fetch base URL for header audit",
                command=f"GET {base_url}",
                http_method="GET",
                url=base_url,
                verdict="inconclusive",
                reasoning=f"Could not retrieve response: {exc}",
            )
        )
        return activities

    headers = {k.lower(): v for k, v in resp.headers.items()}
    status = resp.status_code

    checks: list[tuple[str, str, str, str, str]] = [
        (
            "Strict-Transport-Security",
            "strict-transport-security",
            "secure",
            "HSTS tells browsers to use HTTPS only — reduces downgrade/MITM risk.",
            "No HSTS on the main response. Browsers may stay on HTTP until redirect.",
        ),
        (
            "Content-Security-Policy",
            "content-security-policy",
            "secure",
            "CSP limits script/style sources and reduces XSS blast radius.",
            "No CSP (or report-only) detected. Inline XSS may execute without extra barriers.",
        ),
        (
            "X-Content-Type-Options",
            "x-content-type-options",
            "secure",
            "nosniff stops MIME-type sniffing that can turn uploads into executable content.",
            "Missing or not 'nosniff'. Browsers may misinterpret content types.",
        ),
        (
            "X-Frame-Options / frame-ancestors",
            "x-frame-options",
            "secure",
            "Clickjacking protection via frame denial or CSP frame-ancestors.",
            "No X-Frame-Options and no frame-ancestors in CSP — page may be embeddable in iframes.",
        ),
    ]

    for label, key, good_verdict, good_reason, bad_reason in checks:
        present = key in headers or (
            key == "content-security-policy"
            and "content-security-policy-report-only" in headers
        )
        if key == "x-content-type-options":
            present = headers.get(key, "").lower() == "nosniff"
        if key == "x-frame-options":
            present = key in headers or "frame-ancestors" in headers.get(
                "content-security-policy", ""
            )

        value = headers.get(key, "")
        activities.append(
            activity_detail(
                module="security",
                step=f"Check {label}",
                command=f"GET {base_url}",
                http_method="GET",
                url=base_url,
                verdict=good_verdict if present else "vulnerable",
                reasoning=good_reason if present else bad_reason,
                request_summary=f"GET {base_url}",
                response_summary=f"HTTP {status}; {label}: {value[:80] if value else '(absent)'}",
                result={
                    "kind": "security",
                    "header": label,
                    "present": present,
                    "value": value[:200] if value else None,
                },
                result_role="probe",
            )
        )

    set_cookie = resp.headers.get("set-cookie", "")
    if set_cookie and any(
        x in set_cookie.lower() for x in ("session", "auth", "token", "sid")
    ):
        missing = []
        if "secure" not in set_cookie.lower():
            missing.append("Secure")
        if "httponly" not in set_cookie.lower():
            missing.append("HttpOnly")
        if "samesite" not in set_cookie.lower():
            missing.append("SameSite")
        activities.append(
            activity_detail(
                module="security",
                step="Session cookie flags",
                command=f"GET {base_url}",
                http_method="GET",
                url=base_url,
                verdict="secure" if not missing else "vulnerable",
                reasoning=(
                    "Session cookie uses Secure/HttpOnly/SameSite — limits theft via XSS/network."
                    if not missing
                    else f"Session cookie missing: {', '.join(missing)} — easier session hijack via XSS or HTTP."
                ),
                response_summary=set_cookie[:120],
                result={
                    "kind": "security",
                    "missing_flags": missing,
                    "cookie_preview": set_cookie[:120],
                },
                result_role="probe",
            )
        )

    return activities
