"""Keep authenticated session alive; avoid crawling logout."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

from app.logging_config import get_logger
from app.scanners.http_client import ScopedHttpClient

logger = get_logger(__name__)

LOGOUT_PATH_RE = re.compile(
    r"(?:/logout|/sign[-_]?out|/logoff|/exit|/wp-login\.php\?action=logout)",
    re.I,
)


def is_logout_url(url: str) -> bool:
    try:
        path = urlparse(url).path or ""
        query = urlparse(url).query or ""
    except Exception:
        return False
    blob = f"{path}?{query}"
    return bool(LOGOUT_PATH_RE.search(blob)) or "action=logout" in blob.lower()


def filter_logout_urls(urls: list[str]) -> list[str]:
    return [u for u in urls if u and not is_logout_url(u)]


async def refresh_session_if_needed(
    http: ScopedHttpClient,
    auth: dict[str, Any],
    base_url: str,
    *,
    apply_auth_cb,
) -> bool:
    """Ping verify_url; re-login if session looks dead. Returns True if ok."""
    if not auth or not auth.get("enabled"):
        return True
    verify = auth.get("verify_url") or urljoin(base_url.rstrip("/") + "/", "")
    try:
        r = await http.get(verify)
    except Exception:
        return False
    body = (r.text or "").lower()
    dead = r.status_code in (401, 403) or any(
        x in body for x in ("wp-login", "name=\"password\"", "type=\"password\"", "sign in", "войти")
    ) and "logout" not in body and "log out" not in body
    # Heuristic: login form markers without logout → likely logged out
    if dead or (r.status_code in (301, 302) and "login" in (r.headers.get("location") or "").lower()):
        logger.info("session_keepalive_relogin", verify=verify)
        try:
            await apply_auth_cb(http, auth, base_url)
            return True
        except Exception as exc:
            logger.warning("session_keepalive_failed", error=str(exc))
            return False
    return True
