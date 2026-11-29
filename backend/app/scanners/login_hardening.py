"""Login form hardening checks for WEBAUDIT DAST (authorized targets).

- Popular default credential pairs (short list)
- Brute-force lockout / rate-limit detection
- Input sanitization vs SQL error / auth-bypass probes on login fields
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urljoin

from app.scanners.http_client import ScopedHttpClient
from app.scanners.login_attacker import (
    LOGIN_FAIL_HINTS,
    LOGIN_SUCCESS_HINTS,
    _find_login_forms,
    _parse_forms_from_html,
    is_admin_login_url,
)
from app.scanners.types import ScanFinding

OnScanProgress = Callable[[str, str, dict[str, Any]], Awaitable[None]]

POPULAR_CREDENTIALS: list[tuple[str, str]] = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("admin", "admin123"),
    ("admin", "Password1"),
    ("admin", "qwerty"),
    ("admin", "letmein"),
    ("admin", "welcome"),
    ("admin", "passw0rd"),
    ("administrator", "admin"),
    ("administrator", "password"),
    ("root", "root"),
    ("root", "toor"),
    ("test", "test"),
    ("user", "user"),
    ("guest", "guest"),
    ("demo", "demo"),
]

SQLI_LOGIN_PROBES: list[tuple[str, str, str]] = [
    ("sqli_or", "admin' OR '1'='1", "x"),
    ("sqli_comment", "admin'--", "x"),
    ("sqli_or_dq", '" OR 1=1--', "x"),
    ("sqli_user_field", "' OR '1'='1' --", "password"),
]

_SQL_ERR = (
    "sql syntax",
    "mysql_",
    "mysqli_",
    "odbc",
    "ora-",
    "sqlite",
    "unclosed quotation",
    "syntax error",
)

_LOCKOUT_HINTS = (
    "account lockout",
    "account locked",
    "locked out",
    "too many attempts",
    "too many failed",
    "rate limit",
    "rate-limit",
    "try again later",
    "temporarily blocked",
    "temporarily locked",
    "account disabled",
    "complete the captcha",
    "solve the captcha",
)


def _looks_success(body: str, status: int, fail_status: int, fail_len: int) -> bool:
    bl = body.lower()
    if any(h in bl for h in LOGIN_SUCCESS_HINTS) and not any(h in bl for h in LOGIN_FAIL_HINTS):
        return True
    if status in (302, 303) and status != fail_status:
        return True
    if status == 200 and abs(len(body) - fail_len) > max(80, int(fail_len * 0.25)):
        if "logout" in bl or "dashboard" in bl:
            return True
    return False


def _lockout_signal(status: int, headers: dict, body: str) -> bool:
    if status in (429, 423):
        return True
    if headers.get("retry-after"):
        return True
    bl = body.lower()
    return any(h in bl for h in _LOCKOUT_HINTS)


async def _post_login(
    http: ScopedHttpClient, form: dict, user: str, password: str
) -> tuple[int, str, dict]:
    data = {**(form.get("extra") or {}), form["username_field"]: user, form["password_field"]: password}
    if form.get("method", "POST").upper() == "GET":
        resp = await http.get(form["url"], params=data)
    else:
        resp = await http.post(form["url"], data=data)
    return resp.status_code, resp.text or "", dict(resp.headers)


async def check_login_hardening(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
    *,
    safe_mode: bool = True,
    on_progress: OnScanProgress | None = None,
    stop_check: Callable[[], bool] | None = None,
    max_lockout_probes: int = 12,
) -> list[ScanFinding]:
    """Lightweight login checks suitable for active phase (not full wordlist spray)."""
    findings: list[ScanFinding] = []
    forms = _find_login_forms(endpoints, base_url)
    if not forms:
        # Try common login URLs
        for path in ("/login.php", "/login", "/user/login", "/wp-login.php"):
            url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
            try:
                r = await http.get(url)
                forms.extend(_parse_forms_from_html(r.text or "", url, base_url))
            except Exception:
                continue
    # Dedup
    seen: set[str] = set()
    uniq = []
    for f in forms:
        key = f"{f['url']}:{f['username_field']}"
        if key in seen:
            continue
        seen.add(key)
        uniq.append(f)
    forms = uniq[:4]
    if not forms:
        return findings

    creds = POPULAR_CREDENTIALS[:10] if safe_mode else POPULAR_CREDENTIALS

    for form in forms:
        if stop_check and stop_check():
            break
        # Baseline failed login
        try:
            fail_st, fail_body, _ = await _post_login(
                http, form, "webaudit_invalid_user_xyz", "webaudit_invalid_pass_xyz"
            )
        except Exception:
            continue
        fail_len = len(fail_body)

        # --- Popular credentials ---
        for user, password in creds:
            if stop_check and stop_check():
                break
            if on_progress:
                await on_progress(
                    "login_hardening",
                    f"Popular credential probe {user} / *** @ {form['url'][:60]}",
                    {"url": form["url"], "username": user},
                )
            try:
                st, body, hdrs = await _post_login(http, form, user, password)
            except Exception:
                continue
            if _looks_success(body, st, fail_st, fail_len):
                findings.append(
                    ScanFinding(
                        title=f"Weak/default credentials accepted: {user} @ {form['url'][:70]}",
                        category="auth-bypass",
                        severity="critical" if is_admin_login_url(form["url"]) else "high",
                        description=(
                            "Login form accepted a common default credential pair. "
                            "Rotate credentials and enforce lockout policies."
                        ),
                        evidence={
                            "attack_type": "login_default_creds",
                            "url": form["url"],
                            "username": user,
                            "status": st,
                            "confirmed": True,
                        },
                        reproduction_steps=[
                            f"POST {form['url']}",
                            f"username={user} password=(common default)",
                        ],
                        confirmed=True,
                    )
                )
                break

        # --- Lockout detection ---
        lockout_seen = False
        attempts = 0
        probe_user = "webaudit_lockout_probe"
        for i in range(max_lockout_probes if not safe_mode else min(8, max_lockout_probes)):
            if stop_check and stop_check():
                break
            attempts += 1
            try:
                st, body, hdrs = await _post_login(http, form, probe_user, f"badpass{i}")
            except Exception:
                continue
            hdrs_l = {k.lower(): v for k, v in hdrs.items()}
            # Require HTTP throttle OR ≥3 attempts with body hint (avoid FP on first fail page).
            hard = st in (429, 423) or bool(hdrs_l.get("retry-after"))
            soft = attempts >= 3 and _lockout_signal(st, hdrs_l, body)
            if hard or soft:
                lockout_seen = True
                findings.append(
                    ScanFinding(
                        title=f"Brute-force lockout / rate-limit after {attempts} attempts",
                        category="auth-lockout",
                        severity="info",
                        description=(
                            "Login endpoint showed lockout or rate-limiting after repeated failures — "
                            "good control. Confirm threshold and unlock policy."
                        ),
                        evidence={
                            "attack_type": "login_lockout_detected",
                            "url": form["url"],
                            "attempts": attempts,
                            "status": st,
                            "confirmed": True,
                            "diagnostic": False,
                        },
                        reproduction_steps=[
                            f"Send {attempts}+ failed logins to {form['url']}",
                            "Observe 429/423/Retry-After or lockout message",
                        ],
                        confirmed=True,
                    )
                )
                break
        if not lockout_seen and attempts >= (6 if safe_mode else 10):
            findings.append(
                ScanFinding(
                    title=f"No brute-force lockout observed after {attempts} failed logins",
                    category="auth-lockout",
                    severity="medium",
                    description=(
                        "Repeated failed logins did not trigger lockout, CAPTCHA, or rate-limit. "
                        "Consider account lockout / progressive delays / CAPTCHA."
                    ),
                    evidence={
                        "attack_type": "login_no_lockout",
                        "url": form["url"],
                        "attempts": attempts,
                        "confirmed": False,
                    },
                    reproduction_steps=[
                        f"Send {attempts} failed POSTs to {form['url']}",
                        "Confirm responses stay 200 without lockout signals",
                    ],
                    confirmed=False,
                )
            )

        # --- Sanitization / SQLi on login fields ---
        for label, user_payload, pass_payload in SQLI_LOGIN_PROBES:
            if stop_check and stop_check():
                break
            if on_progress:
                await on_progress(
                    "login_hardening",
                    f"Login input probe «{label}»",
                    {"url": form["url"], "probe": label},
                )
            try:
                st, body, _ = await _post_login(http, form, user_payload, pass_payload)
            except Exception:
                continue
            bl = body.lower()
            sql_err = any(x in bl for x in _SQL_ERR)
            bypass = _looks_success(body, st, fail_st, fail_len)
            if bypass:
                findings.append(
                    ScanFinding(
                        title=f"Login SQLi / auth bypass probe succeeded ({label})",
                        category="sqli",
                        severity="critical",
                        description=(
                            "Authentication form accepted a SQL injection-style username/password "
                            "and appeared to grant a session. Confirm and patch parameterized queries."
                        ),
                        evidence={
                            "attack_type": "login_sqli_bypass",
                            "url": form["url"],
                            "probe": label,
                            "status": st,
                            "confirmed": True,
                        },
                        reproduction_steps=[
                            f"POST {form['url']} with probe {label}",
                            "Check for authenticated session",
                        ],
                        confirmed=True,
                    )
                )
                break
            if sql_err:
                findings.append(
                    ScanFinding(
                        title=f"SQL error on login form ({label})",
                        category="sqli",
                        severity="high",
                        description=(
                            "Login response contains a database error after special characters — "
                            "likely unsanitized input concatenated into SQL."
                        ),
                        evidence={
                            "attack_type": "login_sql_error",
                            "url": form["url"],
                            "probe": label,
                            "status": st,
                            "response_preview": body[:400],
                            "confirmed": True,
                        },
                        reproduction_steps=[
                            f"POST {form['url']} username={user_payload!r}",
                            "Observe SQL error text in response",
                        ],
                        confirmed=True,
                    )
                )
                break

        # Sanitization heuristic: specials stripped vs baseline echo
        try:
            st1, body1, _ = await _post_login(http, form, "admin<>'\"", "x")
            st2, body2, _ = await _post_login(http, form, "admin", "x")
            if "admin<>'\"" not in body1 and "admin" in body2 and not any(
                x in body1.lower() for x in _SQL_ERR
            ):
                findings.append(
                    ScanFinding(
                        title="Login input appears to strip/sanitize special characters",
                        category="auth-hardening",
                        severity="info",
                        description=(
                            "Special characters in username were not reflected and no SQL error "
                            "was observed — possible input sanitization (verify allow-list)."
                        ),
                        evidence={
                            "attack_type": "login_input_sanitized",
                            "url": form["url"],
                            "confirmed": False,
                            "diagnostic": True,
                        },
                        confirmed=False,
                        diagnostic=True,
                    )
                )
        except Exception:
            pass

    return findings
