"""Light subdomain / takeover fingerprint hints from response bodies."""

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

TAKEOVER_STRINGS = (
    "There isn't a GitHub Pages site here",
    "NoSuchBucket",
    "Heroku | No such app",
    "The specified bucket does not exist",
    "Fastly error: unknown domain",
)


async def check_subdomain_takeover_hints(http: ScopedHttpClient, base_url: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    try:
        resp = await http.get(base_url)
        body = resp.text or ""
    except Exception:
        return findings
    for hint in TAKEOVER_STRINGS:
        if hint.lower() in body.lower():
            findings.append(
                ScanFinding(
                    title="Possible subdomain takeover fingerprint",
                    category="subdomain-takeover",
                    severity="medium",
                    description=f"Response contains known SaaS takeover string: {hint[:50]}",
                    evidence={"url": base_url, "fingerprint": hint},
                    confirmed=False,
                )
            )
    return findings
