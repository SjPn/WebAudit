"""Live scan activity events (xalgorix-style feed)."""

from collections.abc import Awaitable, Callable
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.storage.models import ScanEvent

_event_hook: Callable[[str, dict[str, Any]], Awaitable[None]] | None = None


def register_scan_event_hook(fn: Callable[[str, dict[str, Any]], Awaitable[None]]) -> None:
    global _event_hook
    _event_hook = fn


async def emit_scan_event(
    db: AsyncSession,
    scan_id: str,
    event_type: str,
    message: str,
    *,
    level: str = "info",
    detail: dict | None = None,
    commit: bool = False,
) -> ScanEvent:
    event = ScanEvent(
        scan_id=scan_id,
        event_type=event_type,
        level=level,
        message=message,
        detail=detail or {},
    )
    db.add(event)
    await db.flush()
    if commit:
        await db.commit()

    payload = {
        "type": "scan_event",
        "event_type": event_type,
        "level": level,
        "message": message,
        "detail": detail or {},
        "created_at": event.created_at.isoformat() if event.created_at else None,
    }
    if _event_hook is not None:
        await _event_hook(scan_id, payload)

    from app.api.scan_events import notify_scan_progress

    await notify_scan_progress(scan_id)
    return event
