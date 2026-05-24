"""Active WebSocket security checks (beyond discovery)."""

from __future__ import annotations

import asyncio
import json
import re
from urllib.parse import urlparse

from app.scanners.types import ScanFinding

try:
    import websockets
except ImportError:
    websockets = None  # type: ignore


WS_URL_RE = re.compile(r"wss?://[^\s\"'<>]+", re.I)


async def test_websocket_endpoints(
    base_url: str,
    page_urls: list[str],
    http_get_text,
) -> list[ScanFinding]:
    if not websockets:
        return []

    findings: list[ScanFinding] = []
    discovered: set[str] = set()

    for page in page_urls[:15]:
        try:
            body = await http_get_text(page)
        except Exception:
            continue
        for m in WS_URL_RE.finditer(body or ""):
            discovered.add(m.group(0).rstrip("'\""))

    for ws_url in list(discovered)[:5]:
        parsed = urlparse(ws_url)
        if parsed.scheme not in ("ws", "wss"):
            continue
        try:
            async with asyncio.wait_for(
                websockets.connect(ws_url, open_timeout=8, close_timeout=3),
                timeout=12,
            ) as ws:
                findings.append(
                    ScanFinding(
                        title=f"WebSocket accepts connection: {ws_url[:80]}",
                        category="websocket",
                        severity="info",
                        description="Endpoint accepted TCP/WebSocket upgrade without extra client auth.",
                        evidence={"url": ws_url, "attack_type": "ws_connect"},
                        confirmed=True,
                    )
                )
                probes = [
                    '{"type":"ping"}',
                    '{"action":"subscribe","channel":"*"}',
                    "<probe>WEBAUDIT</probe>",
                ]
                for probe in probes:
                    try:
                        await ws.send(probe)
                        reply = await asyncio.wait_for(ws.recv(), timeout=3)
                        if reply and len(reply) > 2:
                            findings.append(
                                ScanFinding(
                                    title="WebSocket reflects or responds to probe input",
                                    category="websocket",
                                    severity="medium",
                                    description="Server returned data after sending test message — review for injection.",
                                    evidence={
                                        "url": ws_url,
                                        "probe": probe[:100],
                                        "reply": str(reply)[:300],
                                    },
                                    confirmed=False,
                                )
                            )
                            break
                    except asyncio.TimeoutError:
                        continue
        except Exception as e:
            findings.append(
                ScanFinding(
                    title=f"WebSocket connection failed: {ws_url[:60]}",
                    category="websocket",
                    severity="info",
                    description=str(e)[:200],
                    evidence={"url": ws_url},
                    confirmed=False,
                )
            )

    return findings
