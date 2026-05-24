"""Scan progress notifications (avoids circular imports with routers)."""

from collections.abc import Awaitable, Callable
from typing import Any

_broadcast_fn: Callable[[str], Awaitable[None]] | None = None


def register_scan_broadcast(fn: Callable[[str], Awaitable[None]]) -> None:
    global _broadcast_fn
    _broadcast_fn = fn


async def notify_scan_progress(scan_id: str) -> None:
    if _broadcast_fn is not None:
        await _broadcast_fn(scan_id)
