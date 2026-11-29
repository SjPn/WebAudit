"""Mark long-running scans as timed out (zombie cleanup)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.storage.models import Scan, ScanStatus


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def is_scan_stale(scan: Scan, hours: float | None = None) -> bool:
    """True when scan looks stuck in running/pending/paused beyond threshold."""
    if scan.status not in (ScanStatus.RUNNING, ScanStatus.PENDING, ScanStatus.PAUSED):
        return False
    settings = get_settings()
    limit_h = hours if hours is not None else settings.scan_stale_hours
    # Prefer started_at; fall back to created_at / updated_at so brand-new PENDING
    # scans (started_at still null) are not killed by the watchdog on the next tick.
    anchor = (
        _as_utc(scan.started_at)
        or _as_utc(getattr(scan, "created_at", None))
        or _as_utc(getattr(scan, "updated_at", None))
    )
    if anchor is None:
        # No timestamps yet — treat as fresh, never stale.
        return False
    return datetime.now(timezone.utc) - anchor > timedelta(hours=limit_h)


async def reconcile_stale_scans(db: AsyncSession) -> int:
    """Stop zombie scans; returns count updated."""
    result = await db.execute(
        select(Scan).where(
            Scan.status.in_([ScanStatus.RUNNING, ScanStatus.PENDING, ScanStatus.PAUSED]),
            Scan.deleted_at.is_(None),
        )
    )
    scans = list(result.scalars().all())
    updated = 0
    now = datetime.now(timezone.utc)
    for scan in scans:
        if not is_scan_stale(scan):
            continue
        phase = scan.current_phase or "unknown"
        scan.status = ScanStatus.ERROR
        scan.emergency_stopped = True
        scan.completed_at = now
        scan.error_message = (
            f"Scan watchdog: timed out on phase '{phase}' "
            f"(>{get_settings().scan_stale_hours}h). Stop or hide this scan and start a new one."
        )
        updated += 1
    if updated:
        await db.commit()
    return updated
