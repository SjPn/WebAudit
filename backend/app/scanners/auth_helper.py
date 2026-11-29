"""Optional authenticated session for crawls and active tests."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

from app.logging_config import get_logger
from app.scanners.http_client import ScopedHttpClient

logger = get_logger(__name__)

CSRF_FIELD_NAMES = frozenset(
    {
        "csrf",
        "csrf_token",
        "csrftoken",
        "_csrf",
        "authenticity_token",
        "csrfmiddlewaretoken",
        "user_token",  # DVWA
        "_token",
    }
)

_HIDDEN_INPUT_RE = re.compile(
    r"""<input[^>]+type=["']hidden["'][^>]*>""",
    re.IGNORECASE,
)
_NAME_RE = re.compile(r"""name=["']([^"']+)["']""", re.IGNORECASE)
_VALUE_RE = re.compile(r"""value=["']([^"']*)["']""", re.IGNORECASE)


def auth_config_from_scan(scan_config: dict) -> dict[str, Any]:
    auth = dict(scan_config.get("auth") or {})
    if scan_config.get("auth_enabled"):
        auth = {**auth, "enabled": True}
    # Prefer explicit auth; else map first auth_role into login session.
    if not auth.get("enabled"):
        roles = scan_config.get("auth_roles") or []
        if roles and isinstance(roles[0], dict):
            role = roles[0]
            if role.get("username") or role.get("cookies") or role.get("bearer"):
                auth = {
                    "enabled": True,
                    "username": role.get("username"),
                    "password": role.get("password"),
                    "login_url": role.get("login_url"),
                    "cookies": role.get("cookies") or {},
                    "bearer": role.get("bearer") or role.get("bearer_token"),
                    "username_field": role.get("username_field", "username"),
                    "password_field": role.get("password_field", "password"),
                    "extra_fields": role.get("extra_fields") or {},
                }
    return auth


def extract_csrf_fields(html: str) -> dict[str, str]:
    """Pull CSRF / anti-forgery hidden fields from a login HTML form."""
    found: dict[str, str] = {}
    if not html:
        return found
    for tag in _HIDDEN_INPUT_RE.findall(html):
        name_m = _NAME_RE.search(tag)
        if not name_m:
            continue
        name = name_m.group(1)
        if name.lower() not in CSRF_FIELD_NAMES and "token" not in name.lower():
            continue
        val_m = _VALUE_RE.search(tag)
        found[name] = val_m.group(1) if val_m else ""
    return found


async def ensure_session(http: ScopedHttpClient, auth: dict[str, Any], base_url: str) -> bool:
    """Re-login if verify_url looks logged-out. Used between long scan phases."""
    from app.scanners.session_keepalive import refresh_session_if_needed

    if not auth or not auth.get("enabled"):
        return True
    return await refresh_session_if_needed(http, auth, base_url, apply_auth_cb=apply_auth)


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
    extra = dict(auth.get("extra_fields") or {})

    try:
        # Fetch login form for CSRF tokens (DVWA user_token, Django, etc.)
        form_html = ""
        try:
            form_resp = await http.get(login_url)
            form_html = form_resp.text or ""
        except Exception as e:
            logger.warning("auth_login_form_fetch_failed", error=str(e))

        csrf = extract_csrf_fields(form_html)
        data = {user_field: username, pass_field: password, **csrf, **extra}
        # DVWA / many PHP labs expect a submit control name
        if "Login" not in data and "login" not in {k.lower() for k in data}:
            data["Login"] = "Login"

        resp = await http.post(login_url, data=data)
        logger.info(
            "auth_login_attempted",
            url=login_url,
            status=getattr(resp, "status_code", None),
            csrf_fields=list(csrf.keys()),
        )
        # Verify session — many labs (DVWA) redirect protected pages to login on failure.
        verify_url = auth.get("verify_url") or urljoin(base_url.rstrip("/") + "/", "")
        try:
            check = await http.get(verify_url)
            body_l = (check.text or "").lower()
            still_login = (
                "name=\"username\"" in body_l
                or "name='username'" in body_l
                or "login.php" in str(getattr(check, "url", "")).lower()
            ) and "logout" not in body_l[:4000]
            if still_login:
                # Retry once with a fresh CSRF token
                form2 = await http.get(login_url)
                csrf2 = extract_csrf_fields(form2.text or "")
                data2 = {user_field: username, pass_field: password, **csrf2, **extra}
                if "Login" not in data2:
                    data2["Login"] = "Login"
                await http.post(login_url, data=data2)
                check2 = await http.get(verify_url)
                body2 = (check2.text or "").lower()
                ok = "logout" in body2 or (
                    "name=\"username\"" not in body2 and "login.php" not in body2[:1500]
                )
                logger.info("auth_login_verify", ok=ok, verify_url=verify_url)
            else:
                logger.info("auth_login_verify", ok=True, verify_url=verify_url)
        except Exception as ve:
            logger.warning("auth_login_verify_failed", error=str(ve))

        # DVWA labs: force low security so intentional vulns are reachable in benchmarks.
        if http._client and (
            "dvwa" in (login_url or "").lower()
            or "dvwa" in (base_url or "").lower()
            or ":8081" in (base_url or "")
        ):
            # httpx raises if multiple "security" cookies already exist — purge then set once.
            try:
                jar = http._client.cookies.jar
                for c in list(jar):
                    if getattr(c, "name", None) == "security":
                        try:
                            jar.clear(c.domain, c.path, c.name)
                        except Exception:
                            pass
            except Exception:
                pass
            try:
                http._client.cookies.set("security", "low")
            except Exception as ce:
                logger.debug("dvwa_security_cookie_set_failed", error=str(ce))
    except Exception as e:
        logger.warning("auth_login_failed", error=str(e))
