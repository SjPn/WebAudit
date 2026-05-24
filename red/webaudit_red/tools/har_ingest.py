"""HAR ingest for Red engagements — seed WEBAUDIT scan via API."""

from __future__ import annotations

import httpx

from webaudit_red.config import get_settings


async def ingest_har_to_webaudit(scan_id: str, har_bytes: bytes) -> dict:
    settings = get_settings()
    base = settings.webaudit_api_url.rstrip("/") + settings.webaudit_api_prefix
    url = f"{base}/scans/{scan_id}/har"
    async with httpx.AsyncClient(timeout=60.0) as client:
        r = await client.post(url, files={"upload": ("capture.har", har_bytes, "application/json")})
        if r.status_code >= 400:
            return {"error": r.text, "status": r.status_code}
        return r.json()


async def parse_har_summary(har_bytes: bytes) -> dict:
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[3]
    backend = root.parent / "backend"
    if str(backend) not in sys.path:
        sys.path.insert(0, str(backend))
    from app.har.parser import parse_har, har_to_endpoints  # noqa: WPS433

    entries = parse_har(har_bytes)
    eps = har_to_endpoints(entries)
    methods: dict[str, int] = {}
    for e in entries:
        methods[e.method] = methods.get(e.method, 0) + 1
    return {
        "entries": len(entries),
        "unique_endpoints": len(eps),
        "methods": methods,
        "sample_urls": [e.url for e in entries[:10]],
    }
