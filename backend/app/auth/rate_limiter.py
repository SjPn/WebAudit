"""Token-bucket rate limiter for outbound requests."""

import asyncio
import time


class RateLimitAbort(RuntimeError):
    """Raised when the target is repeatedly throttling/blocking the scan."""


class RateLimiter:
    """Simple async rate limiter (requests per second)."""

    def __init__(
        self,
        rps: float = 2.0,
        *,
        abort_threshold: int = 8,
        max_backoff_seconds: float = 60.0,
    ) -> None:
        self.rps = max(rps, 0.1)
        self._interval = 1.0 / self.rps
        self._last_request = 0.0
        self._lock = asyncio.Lock()
        self._cooldown_until = 0.0
        self._consecutive_blocks = 0
        self.total_blocks = 0
        self.abort_threshold = max(abort_threshold, 2)
        self.max_backoff_seconds = max(max_backoff_seconds, 1.0)
        self.aborted = False

    async def acquire(self) -> None:
        async with self._lock:
            if self.aborted:
                raise RateLimitAbort("Target is repeatedly returning 403/429; scan paused")
            now = time.monotonic()
            elapsed = now - self._last_request
            wait_for = max(self._interval - elapsed, self._cooldown_until - now, 0.0)
            if wait_for:
                await asyncio.sleep(wait_for)
            self._last_request = time.monotonic()

    def report_response(self, status: int, headers: dict | None = None) -> None:
        """Adapt pacing after target throttling and stop before causing a longer ban."""
        if status not in (403, 429):
            self._consecutive_blocks = 0
            return

        self.total_blocks += 1
        self._consecutive_blocks += 1
        retry_after = 0.0
        raw_retry = str((headers or {}).get("retry-after", "")).strip()
        try:
            retry_after = float(raw_retry)
        except ValueError:
            pass
        backoff = min(
            self.max_backoff_seconds,
            max(retry_after, 2.0 ** min(self._consecutive_blocks - 1, 5)),
        )
        self._cooldown_until = max(self._cooldown_until, time.monotonic() + backoff)
        if self._consecutive_blocks >= self.abort_threshold:
            self.aborted = True

    @property
    def consecutive_blocks(self) -> int:
        return self._consecutive_blocks
