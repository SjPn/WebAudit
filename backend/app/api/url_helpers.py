"""URL parsing helpers for targets and scans."""

from urllib.parse import urlparse

from fastapi import HTTPException

from app.auth.scope import ScopeEnforcer


def parse_target_url(url: str) -> tuple[str, str]:
    """Return (domain, base_url) from user input."""
    raw = url.strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"https://{raw}"
    parsed = urlparse(raw)
    if not parsed.hostname:
        raise HTTPException(400, "Invalid URL: no hostname")
    domain = ScopeEnforcer.normalize_domain(parsed.hostname)
    base_url = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    return domain, base_url
