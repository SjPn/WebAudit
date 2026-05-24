"""Extended SSRF hints (metadata paths, DNS-style hosts) — safe_mode gated."""

from urllib.parse import urlparse

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

async def check_extended_ssrf(
    http: ScopedHttpClient, endpoints: list, safe_mode: bool
) -> list[ScanFinding]:
    from app.payloads.wordlist_loader import load_ssrf_extended_urls

    hints = load_ssrf_extended_urls(safe_mode=safe_mode)
    if safe_mode or not hints:
        return []

    findings: list[ScanFinding] = []
    params = ("url", "uri", "path", "dest", "redirect", "target", "feed", "link", "src")
    for ep in endpoints[:25]:
        parsed = urlparse(ep.url)
        qs_keys = [k.lower() for k in (ep.parameters or {}).keys()]
        if not any(p in qs_keys for p in params):
            continue
        for hint in hints:
            test_params = dict(ep.parameters or {})
            for k in test_params:
                if k.lower() in params:
                    test_params[k] = hint
                    break
            else:
                test_params["url"] = hint
            try:
                from app.fuzzers.engine import FuzzEngine

                test_url = FuzzEngine._build_url(ep.url, test_params)
                resp = await http.get(test_url)
            except Exception:
                continue
            body = (resp.text or "").lower()
            if any(x in body for x in ("ami-id", "instance-id", "computeMetadata", "meta-data")):
                findings.append(
                    ScanFinding(
                        title="Possible SSRF to cloud metadata",
                        category="ssrf",
                        severity="critical",
                        description="Response hints at cloud metadata content.",
                        evidence={"url": test_url, "hint": hint, "preview": body[:200]},
                        confirmed=True,
                    )
                )
    return findings
