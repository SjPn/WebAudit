"""PII and sensitive data patterns in HTTP responses."""

from __future__ import annotations

import re

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

PII_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "low"),
    ("ssn_us", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "high"),
    (
        "credit_card",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "medium",  # high only after Luhn + payment context
    ),
    ("phone", re.compile(r"\b\+?\d{10,14}\b"), "info"),
    # Password-hash leaks (not proof of MD5-at-rest, but strong signal if dumped)
    (
        "md5_hash",
        re.compile(r"\b[a-fA-F0-9]{32}\b"),
        "medium",
    ),
    (
        "sha1_hash",
        re.compile(r"\b[a-fA-F0-9]{40}\b"),
        "medium",
    ),
    (
        "bcrypt_hash",
        re.compile(r"\$2[aby]?\$\d{2}\$[./A-Za-z0-9]{53}"),
        "high",
    ),
]


def _luhn_ok(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if len(nums) < 13 or len(nums) > 19:
        return False
    checksum = 0
    parity = len(nums) % 2
    for i, n in enumerate(nums):
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        checksum += n
    return checksum % 10 == 0


def _payment_context(body: str) -> bool:
    blob = body.lower()
    return any(
        k in blob
        for k in (
            "card number",
            "credit card",
            "cvv",
            "cvc",
            "payment",
            "checkout",
            "billing",
            "оплата",
            "карт",
        )
    )


def _password_hash_context(body: str) -> bool:
    blob = body.lower()
    return any(
        k in blob
        for k in (
            "password",
            "passwd",
            "pwd_hash",
            "password_hash",
            "user_pass",
            "bcrypt",
            "md5",
            "sha1",
            "sha256",
            "hashed_password",
            "credentials",
            "$2a$",
            "$2b$",
            "insert into users",
            "dump",
        )
    )


async def check_sensitive_data(http: ScopedHttpClient, base_url: str, endpoints: list) -> list[ScanFinding]:
    """One finding per pattern type; URLs aggregated — avoids email×N noise."""
    urls = [base_url] + [ep.url for ep in endpoints[:30]]
    # pattern -> {urls, samples, severity}
    buckets: dict[str, dict] = {}

    for url in urls:
        try:
            resp = await http.get(url)
            body = resp.text or ""
        except Exception:
            continue
        for name, pattern, severity in PII_PATTERNS:
            matches = pattern.findall(body)
            if not matches:
                continue
            if name == "credit_card":
                valid = []
                for m in matches[:8]:
                    digits = re.sub(r"\D", "", m if isinstance(m, str) else str(m))
                    if _luhn_ok(digits):
                        valid.append(digits[:4] + "…" + digits[-4:])
                if not valid:
                    continue
                sev = "high" if _payment_context(body) else "low"
                samples = valid[:3]
            elif name in ("md5_hash", "sha1_hash"):
                # Hex digests are everywhere (CSS/JS); require password/dump context.
                if not _password_hash_context(body):
                    continue
                samples = []
                for m in matches[:8]:
                    s = str(m)
                    if s.lower() in {"0" * 32, "0" * 40, "f" * 32, "f" * 40}:
                        continue
                    samples.append(s[:12] + "…")
                if not samples:
                    continue
                sev = "high" if "password" in body.lower() else severity
            elif name == "bcrypt_hash":
                samples = [str(m)[:20] + "…" for m in matches[:3]]
                sev = "critical" if _password_hash_context(body) else "high"
            else:
                sev = severity
                samples = [str(m)[:40] for m in matches[:3]]

            bucket = buckets.setdefault(
                name,
                {"urls": [], "samples": [], "severity": sev, "count": 0},
            )
            if url not in bucket["urls"]:
                bucket["urls"].append(url)
            for s in samples:
                if s not in bucket["samples"]:
                    bucket["samples"].append(s)
            bucket["count"] += len(matches)
            # escalate severity if any hit is high
            order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            if order.get(sev, 0) > order.get(bucket["severity"], 0):
                bucket["severity"] = sev

    findings: list[ScanFinding] = []
    for name, data in buckets.items():
        n_urls = len(data["urls"])
        findings.append(
            ScanFinding(
                title=f"Sensitive data pattern: {name}",
                category="sensitive-data",
                severity=data["severity"],
                description=(
                    f"Pattern «{name}» matched on {n_urls} URL(s) "
                    f"({data['count']} hit(s)). "
                    + (
                        "Credit-card-like digits without payment context — treat as low confidence."
                        if name == "credit_card" and data["severity"] == "low"
                        else "Review whether exposure is intentional (contacts page) or a leak."
                    )
                ),
                evidence={
                    "pattern_name": name,
                    "urls": data["urls"][:20],
                    "url": data["urls"][0] if data["urls"] else base_url,
                    "match_preview": (data["samples"] or [""])[0],
                    "samples": data["samples"][:5],
                    "url_count": n_urls,
                    "hit_count": data["count"],
                    "confirmed": False,
                    "confidence_note": (
                        "Regex signal only — not proof of a breach."
                        if name in ("email", "phone", "credit_card")
                        else None
                    ),
                },
                confirmed=False,
            )
        )
    return findings
