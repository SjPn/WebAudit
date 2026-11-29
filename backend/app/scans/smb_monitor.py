"""Due SMB weekly monitors → enqueue lightweight re-scans + health diff alerts."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.knowledge.asm_monitor import build_alert_message, health_diff
from app.logging_config import get_logger
from app.storage.database import async_session
from app.storage.models import SmbMonitor, Target

logger = get_logger(__name__)


async def _notify_asm(message: str) -> None:
    from app.config import get_settings
    import httpx

    settings = get_settings()
    # Discord / SOAR reuse
    if settings.discord_webhook:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                await client.post(settings.discord_webhook, json={"content": message[:1900]})
        except Exception as exc:
            logger.warning("asm_discord_failed", error=str(exc))
    if settings.soar_webhook:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                await client.post(settings.soar_webhook, json={"text": message, "source": "webaudit-asm"})
        except Exception as exc:
            logger.warning("asm_soar_failed", error=str(exc))
    token = settings.telegram_bot_token
    chat = settings.telegram_chat_id
    if token and chat:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                await client.post(
                    f"https://api.telegram.org/bot{token}/sendMessage",
                    json={"chat_id": chat, "text": message[:3500]},
                )
        except Exception as exc:
            logger.warning("asm_telegram_failed", error=str(exc))


async def record_monitor_health(
    monitor_id: str,
    *,
    health: dict,
    scan_id: str | None = None,
) -> dict:
    """Update monitor with new health score and emit regression alert."""
    async with async_session() as db:
        mon = (
            await db.execute(select(SmbMonitor).where(SmbMonitor.id == monitor_id))
        ).scalar_one_or_none()
        if not mon:
            return {"ok": False}
        prev = {
            "health_score": mon.last_health_score or 0,
            "by_severity": (mon.config or {}).get("last_by_severity") or {},
        }
        diff = health_diff(prev, health)
        cfg = dict(mon.config or {})
        cfg["last_by_severity"] = (health.get("counts") or {}).get("by_severity") or {}
        cfg["last_diff"] = diff
        mon.config = cfg
        mon.last_health_score = int(health.get("health_score") or 0)
        if scan_id:
            mon.last_scan_id = scan_id
        target = (
            await db.execute(select(Target).where(Target.id == mon.target_id))
        ).scalar_one_or_none()
        await db.commit()
        if diff.get("regressed") and target:
            msg = build_alert_message(
                target.client_name or target.domain or "target",
                target.base_url,
                diff,
                health,
            )
            await _notify_asm(msg)
        return {"ok": True, "diff": diff}


async def run_due_smb_monitors(*, start_scan_cb=None) -> int:
    """Find due monitors and optionally start scans via callback(target, config)."""
    now = datetime.now(timezone.utc)
    started = 0
    async with async_session() as db:
        rows = (
            await db.execute(select(SmbMonitor).where(SmbMonitor.enabled == True))  # noqa: E712
        ).scalars().all()
        for mon in rows:
            nxt = mon.next_run_at
            if nxt and nxt.tzinfo is None:
                nxt = nxt.replace(tzinfo=timezone.utc)
            if nxt and nxt > now:
                continue
            target = (
                await db.execute(select(Target).where(Target.id == mon.target_id))
            ).scalar_one_or_none()
            if not target:
                continue
            cfg = {
                "scan_profile": "smb",
                "enable_smb_checks": True,
                "assurance_mode": False,
                "safe_mode": True,
                "enable_browser": True,
                "enable_active": True,
                "enable_fuzz": True,
                "enable_secrets": True,
                "enable_security": True,
                "smb_monitor_id": mon.id,
                "confirmed_only_report": True,
                **(mon.config or {}),
            }
            if start_scan_cb:
                try:
                    scan = await start_scan_cb(db, target, cfg)
                    mon.last_scan_id = getattr(scan, "id", None)
                except Exception as exc:
                    logger.warning("smb_monitor_start_failed", monitor=mon.id, error=str(exc))
                    continue
            mon.last_run_at = now
            mon.next_run_at = now + timedelta(hours=int(mon.interval_hours or 168))
            started += 1
        await db.commit()
    if started:
        logger.info("smb_monitors_started", count=started)
    return started
