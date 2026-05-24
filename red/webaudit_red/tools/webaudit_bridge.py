"""Bridge to main WEBAUDIT DAST API (safe deterministic scan)."""

from __future__ import annotations

import httpx

from webaudit_red.config import get_settings


async def webaudit_quick_scan(url: str) -> dict:
    """Trigger WEBAUDIT quick scan and return summary."""
    from webaudit_red.webaudit_client import WebauditClient

    client = WebauditClient()
    try:
        scan = await client.start_scan(url, preset="quick")
    except httpx.ConnectError:
        settings = get_settings()
        return {
            "error": "WEBAUDIT API unreachable",
            "hint": f"Start main backend at {settings.webaudit_api_url}",
        }
    if scan.get("error"):
        return scan
    scan_id = scan.get("id")
    base = client.base
    return {
        "scan_id": scan_id,
        "status": scan.get("status"),
        "message": "WEBAUDIT scan started — poll GET /scans/{id} on main API",
        "poll_url": f"{base}/scans/{scan_id}",
        "findings_url": f"{base}/scans/{scan_id}/findings",
    }
