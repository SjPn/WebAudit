"""Optional authenticated session for crawls and active tests."""

from typing import Any
from urllib.parse import urljoin

from app.logging_config import get_logger
from app.scanners.http_client import ScopedHttpClient

logger = get_logger(__name__)

CSRF_FIELD_NAMES = frozenset(
    {"csrf", "csrf_token", "csrftoken", "_csrf", "authenticity_token", "csrfmiddlewaretoken"}
)


def auth_config_from_scan(scan_config: dict) -> dict[str, Any]:
    auth = scan_config.get("auth") or {}
    if scan_config.get("auth_enabled"):
        auth = {**auth, "enabled": True}
    return auth


async def apply_auth(http: ScopedHttpClient, auth: dict[str, Any], base_url: str) -> None:
    if not auth.get("enabled"):
        return

    bearer = auth.get("bearer_token") or auth.get("bearer")
    if bearer and http._client:
        http._client.headers["Authorization"] = (
            bearer if str(bearer).lower().startswith("bearer ") else f"Bearer {bearer}"
        )

    for name, value in (auth.get("cookies") or {}).items():
        if http._client:
            http._client.cookies.set(name, str(value))

    login_url = auth.get("login_url") or urljoin(base_url, "/login")
    username = auth.get("username")
    password = auth.get("password")
    if not username or not password:
        return

    user_field = auth.get("username_field", "username")
    pass_field = auth.get("password_field", "password")
    extra = auth.get("extra_fields") or {}

    try:
        data = {user_field: username, pass_field: password, **extra}
        await http.post(login_url, data=data)
        logger.info("auth_login_attempted", url=login_url)
    except Exception as e:
        logger.warning("auth_login_failed", error=str(e))
