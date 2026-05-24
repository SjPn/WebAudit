"""HTTP client for main WEBAUDIT API (autonomous engagement)."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any, Literal
from urllib.parse import urlparse

import httpx

from webaudit_red.config import get_settings

ScanPreset = Literal["quick", "full", "red"]

_RED_PRESET_PAYLOAD: dict[str, dict[str, Any]] = {
    "quick": {
        "modules": {
            "recon": True,
            "waf_detect": True,
            "crawl": True,
            "secrets": True,
            "security": True,
            "policy": True,
            "api_checks": False,
            "extended": False,
            "active": False,
            "fuzz": True,
            "browser": False,
            "dir_discovery": False,
            "safe_mode": True,
            "confirmed_only": False,
            "auth_enabled": False,
        },
        "threat_types": ["xss", "sqli", "open_redirect", "csrf", "cors"],
        "methodology_phases": None,
    },
    "full": {
        "modules": {
            "recon": True,
            "dir_discovery": True,
            "waf_detect": True,
            "crawl": True,
            "secrets": True,
            "security": True,
            "policy": True,
            "api_checks": True,
            "extended": True,
            "active": True,
            "fuzz": True,
            "browser": False,
            "safe_mode": True,
            "confirmed_only": False,
            "auth_enabled": False,
        },
        "threat_types": [
            "xss", "sqli", "ssti", "ssrf", "path_traversal", "lfi",
            "open_redirect", "csrf", "cors", "idor", "auth_bypass",
        ],
        "methodology_phases": None,
    },
    "red": {
        "modules": {
            "recon": True,
            "dir_discovery": True,
            "waf_detect": True,
            "crawl": True,
            "secrets": True,
            "security": True,
            "policy": True,
            "api_checks": True,
            "extended": True,
            "active": True,
            "fuzz": True,
            "browser": True,
            "safe_mode": True,
            "confirmed_only": False,
            "auth_enabled": False,
        },
        "threat_types": [
            "xss", "sqli", "ssti", "ssrf", "path_traversal", "lfi",
            "open_redirect", "command_injection", "csrf", "cors", "idor",
            "auth_bypass", "jwt", "graphql_abuse",
        ],
        "methodology_phases": None,
    },
}


class WebauditClient:
    def __init__(self) -> None:
        settings = get_settings()
        self.base = settings.webaudit_api_url.rstrip("/") + settings.webaudit_api_prefix
        self.poll_interval = settings.autonomous_poll_seconds
        self.scan_timeout = settings.autonomous_scan_timeout_seconds

    async def start_scan(
        self,
        url: str,
        preset: ScanPreset = "red",
        scan_instruction: str | None = None,
    ) -> dict[str, Any]:
        body = {"url": url, **_RED_PRESET_PAYLOAD[preset]}
        if scan_instruction:
            body["scan_instruction"] = scan_instruction
        async with httpx.AsyncClient(timeout=60.0) as client:
            r = await client.post(f"{self.base}/scans/quick", json=body)
            if r.status_code >= 400:
                return {"error": r.text, "status": r.status_code}
            return r.json()

    async def get_scan(self, scan_id: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=30.0) as client:
            r = await client.get(f"{self.base}/scans/{scan_id}")
            r.raise_for_status()
            return r.json()

    async def get_findings(self, scan_id: str) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(timeout=60.0) as client:
            r = await client.get(f"{self.base}/scans/{scan_id}/findings")
            r.raise_for_status()
            return r.json()

    async def get_events(self, scan_id: str) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(timeout=30.0) as client:
            r = await client.get(f"{self.base}/scans/{scan_id}/events")
            r.raise_for_status()
            return r.json()

    async def wait_for_scan(
        self, scan_id: str, on_tick: Callable[[dict[str, Any]], None] | None = None
    ) -> dict[str, Any]:
        elapsed = 0
        while elapsed < self.scan_timeout:
            scan = await self.get_scan(scan_id)
            status = scan.get("status", "")
            if on_tick:
                on_tick(scan)
            if status in ("completed", "stopped", "error"):
                return scan
            if status not in ("running", "pending", "paused"):
                return scan
            await asyncio.sleep(self.poll_interval)
            elapsed += self.poll_interval
        return {"status": "timeout", "id": scan_id, "error_message": "Scan wait timeout"}

    def scan_ui_url(self, scan_id: str) -> str:
        return f"{self.base.replace('/api/v1', '')}/scans/{scan_id}"

    @staticmethod
    def host_from_url(url: str) -> str:
        return urlparse(url).hostname or url
