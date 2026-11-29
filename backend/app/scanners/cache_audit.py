"""Low-impact cache/CDN audit for public web responses."""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

CACHE_HEADERS = (
    "cache-control",
    "age",
    "etag",
    "expires",
    "vary",
    "via",
    "x-cache",
    "cf-cache-status",
    "cdn-cache-control",
)
PRIVATE_PATH_HINTS = ("/account", "/profile", "/dashboard", "/admin", "/settings", "/api/me")


def _header_map(resp) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in resp.headers.items()}


def _is_cacheable(headers: dict[str, str]) -> bool:
    cc = headers.get("cache-control", "").lower()
    return "public" in cc or "s-maxage=" in cc or "max-age=" in cc


def _add_canary(url: str) -> str:
    parsed = urlsplit(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query["__webaudit_cache_probe"] = uuid4().hex[:12]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), parsed.fragment))


def _candidate_urls(base_url: str, endpoints: Iterable) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    for url in [base_url, *[getattr(ep, "url", "") for ep in endpoints]]:
        if not url or url in seen:
            continue
        seen.add(url)
        urls.append(url)
        if len(urls) >= 12:
            break
    return urls


async def audit_cache(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
    *,
    safe_mode: bool = True,
) -> tuple[list[ScanFinding], dict]:
    """Inspect cache headers and perform one harmless replay probe in safe mode."""
    findings: list[ScanFinding] = []
    observations: list[dict] = []
    cacheable_private: list[str] = []
    cache_signals: set[str] = set()

    for url in _candidate_urls(base_url, endpoints):
        try:
            resp = await http.get(url)
        except Exception:
            continue
        headers = _header_map(resp)
        present = {name: headers[name] for name in CACHE_HEADERS if headers.get(name)}
        signals = list(present)
        cache_signals.update(signals)
        path = urlsplit(url).path.lower()
        private_hint = any(path == hint or path.startswith(f"{hint}/") for hint in PRIVATE_PATH_HINTS)
        cacheable = _is_cacheable(headers)
        observation = {
            "url": url,
            "status": resp.status_code,
            "cacheable": cacheable,
            "private_path_hint": private_hint,
            "signals": signals,
            "cache_control": headers.get("cache-control"),
            "age": headers.get("age"),
            "etag": headers.get("etag"),
            "x_cache": headers.get("x-cache") or headers.get("cf-cache-status"),
        }
        observations.append(observation)

        if private_hint and cacheable and (
            "set-cookie" in headers or "private" not in headers.get("cache-control", "").lower()
        ):
            cacheable_private.append(url)
            findings.append(
                ScanFinding(
                    title="Potentially cacheable private endpoint",
                    category="cache-misconfiguration",
                    severity="medium",
                    description=(
                        "A profile/admin-like URL returned cacheable directives. "
                        "Verify that personalized responses cannot be served to another user."
                    ),
                    evidence={
                        "url": url,
                        "status": resp.status_code,
                        "cache_headers": present,
                        "has_set_cookie": "set-cookie" in headers,
                        "confirmed": False,
                    },
                    reproduction_steps=[f"GET {url} with two separate authenticated sessions"],
                    confirmed=False,
                )
            )

    replay = None
    if safe_mode:
        probe_url = _add_canary(base_url)
        try:
            first = await http.get(probe_url)
            second = await http.get(probe_url)
            first_headers = _header_map(first)
            second_headers = _header_map(second)
            replay = {
                "url": probe_url,
                "first_status": first.status_code,
                "second_status": second.status_code,
                "first_cache": first_headers.get("x-cache") or first_headers.get("cf-cache-status"),
                "second_cache": second_headers.get("x-cache") or second_headers.get("cf-cache-status"),
                "second_age": second_headers.get("age"),
                "same_body": (first.text or "") == (second.text or ""),
            }
            observations.append({"replay_probe": replay})
        except Exception:
            replay = None

    summary = {
        "kind": "cache_audit",
        "urls_checked": len([x for x in observations if "url" in x]),
        "cache_signals": sorted(cache_signals),
        "cacheable_private_count": len(cacheable_private),
        "cacheable_private_urls": cacheable_private[:10],
        "replay_probe": replay,
        "observations": observations[:20],
        "safe_mode": safe_mode,
        "findings_count": len(findings),
        "note_ru": (
            "Проверены cache-заголовки и выполнен безопасный replay с уникальным harmless-параметром. "
            "Cache poisoning/deception не выполнялись."
        ),
    }
    return findings, summary
