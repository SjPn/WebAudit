"""Smoke DOM XSS probe against local DVWA."""

from __future__ import annotations

import asyncio
import re
import sys

import httpx

from app.auth.rate_limiter import RateLimiter
from app.auth.scope import ScopeEnforcer
from app.browser.playwright_engine import DOM_XSS_MARKER, PlaywrightEngine
from app.scanners.auth_helper import apply_auth
from app.scanners.http_client import ScopedHttpClient

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8088"


async def main() -> None:
    scope = ScopeEnforcer(domain="127.0.0.1", base_url=BASE + "/", scope_patterns=["*"], authorized=True)
    rl = RateLimiter(5.0)
    pw_cookies: list[dict] = []
    async with ScopedHttpClient(scope, rl, scan_id="dom-smoke") as http:
        await apply_auth(
            http,
            {
                "enabled": True,
                "username": "admin",
                "password": "password",
                "login_url": f"{BASE}/login.php",
                "verify_url": f"{BASE}/index.php",
            },
            BASE + "/",
        )
        if http._client:
            for c in http._client.cookies.jar:
                pw_cookies.append(
                    {
                        "name": c.name,
                        "value": c.value,
                        "domain": "127.0.0.1",
                        "path": c.path or "/",
                    }
                )
    print("cookies", [c["name"] for c in pw_cookies])

    # raw check: what does DVWA return for default=
    async with httpx.AsyncClient(cookies={c["name"]: c["value"] for c in pw_cookies}, follow_redirects=True) as c:
        payload = f'<img src=x onerror=alert(1) //{DOM_XSS_MARKER}>'
        from urllib.parse import quote

        url = f"{BASE}/vulnerabilities/xss_d/?default={quote(payload)}"
        r = await c.get(url)
        print("raw", r.status_code, DOM_XSS_MARKER in r.text, "img" in r.text.lower())
        # show snippet around default usage
        m = re.search(r".{0,80}default.{0,120}", r.text, re.I)
        print("snippet", (m.group(0) if m else r.text[500:800])[:200])

    engine = PlaywrightEngine(scope, "dom-smoke", cookies=pw_cookies)
    findings = await engine.scan_dom_xss(
        BASE + "/",
        extra_urls=[f"{BASE}/vulnerabilities/xss_d/", f"{BASE}/vulnerabilities/xss_r/"],
    )
    print("dom_findings", len(findings))
    for f in findings:
        print("-", f.get("title"), f.get("url"), f.get("attack_type"), f.get("sink"))


if __name__ == "__main__":
    asyncio.run(main())
