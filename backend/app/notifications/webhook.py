"""Discord / generic webhook notifications for critical findings."""

import httpx

from app.config import get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


async def notify_scan_complete(
    *,
    scan_id: str,
    target_url: str,
    status: str,
    findings_count: int,
    critical: int,
    high: int,
) -> None:
    settings = get_settings()
    webhook = settings.discord_webhook
    if not webhook:
        return
    content = (
        f"**WEBAUDIT scan finished** — `{status}`\n"
        f"**Target:** {target_url}\n"
        f"**Findings:** {findings_count} (critical: {critical}, high: {high})\n"
        f"Scan: `{scan_id}`"
    )
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            await client.post(webhook, json={"content": content[:1900]})
    except Exception as e:
        logger.warning("webhook_scan_complete_failed", error=str(e))


async def notify_finding(
    *,
    scan_id: str,
    target_url: str,
    title: str,
    severity: str,
    description: str,
    proof: str | None = None,
) -> None:
    settings = get_settings()
    webhook = settings.discord_webhook
    if not webhook:
        return
    min_sev = settings.discord_min_severity.lower()
    if SEVERITY_ORDER.get(severity.lower(), 0) < SEVERITY_ORDER.get(min_sev, 3):
        return

    content = (
        f"**WEBAUDIT** — `{severity.upper()}`\n"
        f"**Target:** {target_url}\n"
        f"**Finding:** {title}\n"
        f"{description[:500]}\n"
    )
    if proof:
        content += f"**Proof:** {proof[:300]}\n"
    content += f"Scan: `{scan_id}`"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            await client.post(webhook, json={"content": content[:1900]})
    except Exception as e:
        logger.warning("webhook_failed", error=str(e))
