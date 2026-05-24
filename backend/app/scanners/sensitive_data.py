"""PII and sensitive data patterns in HTTP responses."""

import re

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

PII_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"), "medium"),
    ("ssn_us", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "high"),
    ("credit_card", re.compile(r"\b(?:\d[ -]*?){13,16}\b"), "high"),
    ("phone", re.compile(r"\b\+?\d{10,14}\b"), "low"),
]


async def check_sensitive_data(http: ScopedHttpClient, base_url: str, endpoints: list) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    urls = [base_url] + [ep.url for ep in endpoints[:20]]
    seen: set[str] = set()

    for url in urls:
        try:
            resp = await http.get(url)
            body = resp.text or ""
        except Exception:
            continue
        for name, pattern, severity in PII_PATTERNS:
            m = pattern.search(body)
            if not m:
                continue
            key = f"{name}:{url}"
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                ScanFinding(
                    title=f"Sensitive data pattern: {name}",
                    category="sensitive-data",
                    severity=severity,
                    description=f"Response at {url} matches {name} pattern.",
                    evidence={"url": url, "match_preview": m.group(0)[:40]},
                    confirmed=False,
                )
            )
    return findings
