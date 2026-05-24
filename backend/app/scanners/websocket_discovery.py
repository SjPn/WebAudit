"""Discover WebSocket endpoints in HTML/JS responses."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

WS_PATTERNS = [
    re.compile(r"wss?://[^\s\"'<>]+", re.IGNORECASE),
    re.compile(r"new\s+WebSocket\s*\(\s*['\"]([^'\"]+)['\"]", re.IGNORECASE),
    re.compile(r"socket\.io\s*\(\s*['\"]([^'\"]+)['\"]?", re.IGNORECASE),
    re.compile(r"['\"]/(ws|websocket|socket\.io)[^'\"]*['\"]", re.IGNORECASE),
]


async def discover_websockets(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
    *,
    max_pages: int = 25,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    seen: set[str] = set()
    base_host = urlparse(base_url).netloc

    urls = [base_url]
    for ep in endpoints[:max_pages]:
        u = getattr(ep, "url", None) or (ep.get("url") if isinstance(ep, dict) else None)
        if u and u not in urls:
            urls.append(u)

    for page_url in urls:
        try:
            resp = await http.get(page_url)
        except Exception:
            continue
        body = resp.text or ""
        candidates: set[str] = set()
        for pat in WS_PATTERNS:
            for m in pat.finditer(body):
                val = m.group(1) if m.lastindex else m.group(0)
                val = val.strip("'\"")
                if val.startswith("/"):
                    val = urljoin(page_url, val)
                elif not val.startswith("ws"):
                    continue
                candidates.add(val)

        for ws_url in candidates:
            if ws_url in seen:
                continue
            seen.add(ws_url)
            host = urlparse(ws_url).netloc or base_host
            if base_host and host and base_host not in host:
                continue
            findings.append(
                ScanFinding(
                    title=f"WebSocket endpoint discovered: {ws_url[:80]}",
                    category="websocket",
                    severity="info",
                    description="WebSocket URL found in page source — review auth and message validation.",
                    evidence={
                        "attack_type": "websocket_discovery",
                        "url": ws_url,
                        "found_on": page_url,
                        "confirmed": True,
                    },
                    reproduction_steps=[f"Inspect {page_url} for WebSocket client code"],
                    confirmed=True,
                )
            )

    return findings
