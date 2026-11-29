from app.auth.rate_limiter import RateLimitAbort, RateLimiter
from app.scanners.cache_audit import _add_canary, _is_cacheable


def test_cacheable_directives():
    assert _is_cacheable({"cache-control": "public, max-age=60"})
    assert _is_cacheable({"cache-control": "private, s-maxage=10"})
    assert not _is_cacheable({"cache-control": "no-store"})


def test_canary_preserves_existing_query():
    url = _add_canary("https://example.test/account?lang=ru")
    assert "lang=ru" in url
    assert "__webaudit_cache_probe=" in url


def test_rate_limiter_aborts_after_repeated_blocks():
    limiter = RateLimiter(2.0, abort_threshold=3, max_backoff_seconds=1)
    limiter.report_response(429, {"retry-after": "0"})
    limiter.report_response(429, {})
    limiter.report_response(403, {})
    assert limiter.aborted is True
    assert limiter.total_blocks == 3


async def test_aborted_rate_limiter_rejects_next_request():
    limiter = RateLimiter(2.0, abort_threshold=2, max_backoff_seconds=1)
    limiter.report_response(429, {})
    limiter.report_response(429, {})
    try:
        await limiter.acquire()
    except RateLimitAbort:
        pass
    else:
        raise AssertionError("Expected repeated target throttling to abort requests")
