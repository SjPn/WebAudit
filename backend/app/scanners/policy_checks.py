"""CSRF, CORS, clickjacking, open redirect, rate-limit probes."""

from urllib.parse import parse_qs, urlencode, urlparse

from app.fuzzers.fuzz_targets import is_static_asset_url
from app.scanners.auth_helper import CSRF_FIELD_NAMES
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

REDIRECT_PARAMS = ("next", "redirect", "url", "return", "returnUrl", "continue", "dest", "target", "redir")
EVIL_ORIGIN = "https://evil.webaudit.local"


async def check_clickjacking(http: ScopedHttpClient, base_url: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    try:
        resp = await http.get(base_url)
    except Exception:
        return findings
    headers = {k.lower(): v for k, v in resp.headers.items()}
    xfo = headers.get("x-frame-options", "").lower()
    csp = headers.get("content-security-policy", "").lower()
    if not xfo and "frame-ancestors" not in csp:
        findings.append(
            ScanFinding(
                title="Clickjacking protection missing",
                category="clickjacking",
                severity="low",
                description="No X-Frame-Options or CSP frame-ancestors on base page. Hardening, not an exploit by itself.",
                evidence={"url": base_url},
            )
        )
    return findings


async def check_csrf_on_forms(endpoints: list) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    for ep in endpoints:
        for form in ep.forms or []:
            method = (form.get("method") or "GET").upper()
            if method not in ("POST", "PUT", "PATCH", "DELETE"):
                continue
            inputs = form.get("inputs") or []
            names = {str(i.get("name", "")).lower() for i in inputs}
            if not names & CSRF_FIELD_NAMES:
                findings.append(
                    ScanFinding(
                        title="State-changing form without CSRF token",
                        category="csrf",
                        severity="medium",
                        description=f"{method} form at {ep.url} has no obvious CSRF field.",
                        evidence={"url": ep.url, "method": method, "action": form.get("action")},
                        reproduction_steps=[f"Submit {method} to {ep.url} without CSRF token"],
                    )
                )
    return findings


async def check_cors(http: ScopedHttpClient, endpoints: list) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    tested: set[str] = set()
    candidates = [ep for ep in endpoints if ep.method in ("GET", "POST", "OPTIONS")][:25]
    for ep in candidates:
        if is_static_asset_url(ep.url):
            continue
        if ep.url in tested:
            continue
        tested.add(ep.url)
        try:
            resp = await http.request(
                "OPTIONS",
                ep.url,
                headers={"Origin": EVIL_ORIGIN, "Access-Control-Request-Method": ep.method},
            )
        except Exception:
            try:
                resp = await http.get(ep.url, headers={"Origin": EVIL_ORIGIN})
            except Exception:
                continue

        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "").lower()
        if acao == "*" and acac == "true":
            findings.append(
                ScanFinding(
                    title="CORS: wildcard origin with credentials",
                    category="cors",
                    severity="high",
                    description="Access-Control-Allow-Origin * with credentials is invalid/misconfigured.",
                    evidence={"url": ep.url, "acao": acao, "acac": acac},
                    confirmed=True,
                )
            )
        elif acao == EVIL_ORIGIN or acao == "*":
            sev = "high" if acac == "true" else "medium"
            if acao == "*" and acac != "true":
                sev = "low"
            findings.append(
                ScanFinding(
                    title="CORS reflects or allows arbitrary origin",
                    category="cors",
                    severity=sev,
                    description=f"Origin {EVIL_ORIGIN} accepted (ACAO={acao}).",
                    evidence={"url": ep.url, "acao": acao, "acac": acac, "test_origin": EVIL_ORIGIN},
                    confirmed=acao == EVIL_ORIGIN,
                )
            )
    return findings


async def check_open_redirects(http: ScopedHttpClient, endpoints: list, safe_mode: bool) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    evil = "//evil.webaudit.local" if safe_mode else "https://evil.webaudit.local"
    for ep in endpoints[:40]:
        parsed = urlparse(ep.url)
        qs = parse_qs(parsed.query)
        for param in REDIRECT_PARAMS:
            if param.lower() not in {k.lower() for k in qs}:
                continue
            test_qs = dict(qs)
            test_qs[param] = [evil]
            new_query = urlencode(test_qs, doseq=True)
            test_url = parsed._replace(query=new_query).geturl()
            try:
                resp = await http.get(test_url, follow_redirects=False)
            except Exception:
                continue
            loc = resp.headers.get("location", "")
            if evil.replace("//", "") in loc or "evil.webaudit" in loc:
                findings.append(
                    ScanFinding(
                        title=f"Open redirect via {param}",
                        category="open_redirect",
                        severity="medium",
                        description=f"Redirect parameter {param} may accept external URLs.",
                        evidence={"url": test_url, "location": loc, "status": resp.status_code},
                        confirmed=True,
                    )
                )
    return findings


async def check_rate_limit_light(http: ScopedHttpClient, base_url: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    statuses: list[int] = []
    for _ in range(8):
        try:
            resp = await http.get(base_url)
            statuses.append(resp.status_code)
        except Exception:
            break
    if 429 in statuses:
        findings.append(
            ScanFinding(
                title="Rate limiting active",
                category="rate-limit",
                severity="info",
                description="HTTP 429 observed during burst requests (good).",
                evidence={"statuses": statuses},
            )
        )
    elif len(statuses) >= 8 and all(s == 200 for s in statuses):
        # A static HTML shell answering 200 is normal. Only flag API/login-like URLs.
        path = urlparse(base_url).path.lower()
        interesting = any(part in path for part in ("/login", "/api", "/auth", "/signin", "/graphql"))
        if not interesting:
            return findings
        findings.append(
            ScanFinding(
                title="No rate limit on burst requests",
                category="rate-limit",
                severity="low",
                description="8 rapid requests to an API/login URL all returned 200.",
                evidence={"statuses": statuses, "url": base_url},
                confirmed=False,
            )
        )
    return findings
