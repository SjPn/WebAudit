"""Token-bucket rate limiter for outbound requests."""

import asyncio
import time


class RateLimiter:
    """Simple async rate limiter (requests per second)."""

    def __init__(self, rps: float = 2.0) -> None:
        self.rps = max(rps, 0.1)
        self._interval = 1.0 / self.rps
        self._last_request = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request
            if elapsed < self._interval:
                await asyncio.sleep(self._interval - elapsed)
            self._last_request = time.monotonic()
