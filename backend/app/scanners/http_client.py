"""Scoped HTTP client with rate limiting and transaction logging."""

import time
from typing import Any

import httpx

from app.auth.rate_limiter import RateLimiter
from app.auth.scope import ScopeEnforcer
from app.config import get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)


class ScopedHttpClient:
    def __init__(
        self,
        scope: ScopeEnforcer,
        rate_limiter: RateLimiter,
        timeout: float = 30.0,
        scan_id: str | None = None,
        verify_tls: bool | None = None,
    ) -> None:
        self.scope = scope
        self.rate_limiter = rate_limiter
        self.timeout = timeout
        self.scan_id = scan_id
        self.verify_tls = (
            get_settings().http_verify_tls if verify_tls is None else verify_tls
        )
        self._client: httpx.AsyncClient | None = None
        self.transactions: list[dict[str, Any]] = []
        self.transport_errors: list[dict[str, str]] = []

    async def __aenter__(self) -> "ScopedHttpClient":
        self._client = httpx.AsyncClient(
            timeout=self.timeout,
            follow_redirects=True,
            verify=self.verify_tls,
            headers={"User-Agent": "WEBAUDIT/1.0 (Authorized Security Testing)"},
        )
        return self

    async def __aexit__(self, *args: object) -> None:
        if self._client:
            await self._client.aclose()

    async def request(
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> httpx.Response:
        self.scope.enforce(url)
        await self.rate_limiter.acquire()
        assert self._client is not None

        start = time.monotonic()
        try:
            response = await self._client.request(method, url, **kwargs)
        except httpx.RequestError as exc:
            self.transport_errors.append(
                {
                    "method": method,
                    "url": url,
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:500],
                }
            )
            logger.debug(
                "http_request_failed",
                method=method,
                url=url,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            raise
        elapsed_ms = (time.monotonic() - start) * 1000
        self.rate_limiter.report_response(response.status_code, dict(response.headers))

        body_preview = response.text[:5000] if response.text else None
        req_body = kwargs.get("content") or kwargs.get("data") or kwargs.get("json")
        req_body_str = str(req_body)[:5000] if req_body else None

        tx = {
            "request_method": method,
            "request_url": url,
            "request_headers": dict(kwargs.get("headers") or {}),
            "request_body": req_body_str,
            "response_status": response.status_code,
            "response_headers": dict(response.headers),
            "response_body": body_preview,
            "payload_used": kwargs.get("params", {}).get("_payload") if isinstance(kwargs.get("params"), dict) else None,
            "timing_ms": elapsed_ms,
        }
        self.transactions.append(tx)
        logger.debug("http_request", method=method, url=url, status=response.status_code, ms=elapsed_ms)
        return response

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", url, **kwargs)
