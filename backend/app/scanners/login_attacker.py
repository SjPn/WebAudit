"""Active login form testing with safe default credential pairs."""

import asyncio
import re
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from app.config import get_settings
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding
from app.scanners.username_enumerator import enumerate_usernames
from app.scanners.credential_paths import resolve_credential_paths, resolve_credential_wordlist_mode
from app.scanners.wordlists import build_credential_pairs, load_credential_wordlists

settings = get_settings()

OnScanProgress = Callable[[str, str, dict[str, Any]], Awaitable[None]]


async def _emit_login_progress(config: dict | None, message: str, **detail: Any) -> None:
    cb: OnScanProgress | None = (config or {}).get("on_scan_progress")
    if cb:
        await cb("credential_brute", message, detail)


LOGIN_SUCCESS_HINTS = (
    "logout",
    "dashboard",
    "welcome",
    "profile",
    "sign out",
    "my account",
)
LOGIN_FAIL_HINTS = (
    "invalid",
    "incorrect",
    "wrong password",
    "failed",
    "error",
    "denied",
)

ADMIN_URL_HINTS = re.compile(
    r"(/admin(?:istrator)?(?:/|$|\?)|"
    r"/wp-login\.php|"
    r"/wp-admin|"
    r"/user/login|"
    r"/login/admin|"
    r"/admin/login|"
    r"/backend/login|"
    r"/manager/html|"
    r"/cpanel|"
    r"/phpmyadmin|"
    r"/adminer\.php|"
    r"/signin|"
    r"/auth/login|"
    r"/account/login)",
    re.I,
)

SAFE_CREDENTIALS: list[tuple[str, str]] = [
    ("admin", "admin"),
    ("admin", "password"),
    ("administrator", "administrator"),
    ("test", "test"),
    ("guest", "guest"),
]

EXTENDED_CREDENTIALS: list[tuple[str, str]] = SAFE_CREDENTIALS + [
    ("root", "root"),
    ("admin", "123456"),
    ("user", "user"),
    ("demo", "demo"),
    ("admin", "admin123"),
    ("test", "password"),
    ("admin", "Password123"),
]

ADMIN_CREDENTIALS: list[tuple[str, str]] = EXTENDED_CREDENTIALS + [
    ("admin", ""),
    ("admin", "1234"),
    ("admin", "12345"),
    ("admin", "password1"),
    ("admin", "changeme"),
    ("administrator", "password"),
    ("administrator", "Password1"),
    ("root", "toor"),
    ("root", "password"),
    ("superadmin", "superadmin"),
    ("sysadmin", "sysadmin"),
    ("webadmin", "webadmin"),
    ("manager", "manager"),
    ("operator", "operator"),
]


def is_admin_login_url(url: str) -> bool:
    path = urlparse(url).path or ""
    return bool(ADMIN_URL_HINTS.search(path) or ADMIN_URL_HINTS.search(url))


def _find_login_forms(endpoints: list, base_url: str) -> list[dict]:
    forms_out: list[dict] = []
    seen: set[str] = set()
    for ep in endpoints:
        for form in ep.forms or []:
            parsed = _parse_form_dict(form, ep.url, base_url)
            if not parsed:
                continue
            key = f"{parsed['url']}:{parsed['username_field']}:{parsed['password_field']}"
            if key in seen:
                continue
            seen.add(key)
            parsed["is_admin"] = is_admin_login_url(parsed["url"]) or is_admin_login_url(ep.url)
            forms_out.append(parsed)
    return forms_out


def _parse_form_dict(form: dict, page_url: str, base_url: str) -> dict | None:
    inputs = form.get("inputs") or []
    user_field = None
    pass_field = None
    for inp in inputs:
        name = (inp.get("name") or "").strip()
        itype = (inp.get("type") or "text").lower()
        lname = name.lower()
        if itype == "password" or "pass" in lname:
            pass_field = name or "password"
        elif itype in ("text", "email", "") and any(
            x in lname for x in ("user", "email", "login", "name", "account")
        ):
            user_field = name or "username"
    if not pass_field:
        return None
    if not user_field:
        user_field = "username"
    action = form.get("action") or page_url
    if not action.startswith("http"):
        action = urljoin(base_url, action)
    return {
        "url": action,
        "method": (form.get("method") or "POST").upper(),
        "username_field": user_field,
        "password_field": pass_field,
        "extra": {
            inp.get("name"): inp.get("value") or ""
            for inp in inputs
            if inp.get("name")
            and inp.get("name") not in (user_field, pass_field)
            and (inp.get("type") or "").lower() == "hidden"
        },
    }


def _discover_admin_login_urls(endpoints: list, base_url: str) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    for ep in endpoints:
        for candidate in (getattr(ep, "url", None),):
            if not candidate or candidate in seen:
                continue
            if is_admin_login_url(candidate):
                seen.add(candidate)
                urls.append(candidate if candidate.startswith("http") else urljoin(base_url, candidate))
    return urls


def _synthetic_admin_form(url: str) -> dict:
    return {
        "url": url,
        "method": "POST",
        "username_field": "username",
        "password_field": "password",
        "extra": {},
        "is_admin": True,
        "synthetic": True,
    }


def _parse_forms_from_html(html: str, page_url: str, base_url: str) -> list[dict]:
    soup = BeautifulSoup(html or "", "lxml")
    out: list[dict] = []
    for form_el in soup.find_all("form"):
        inputs = []
        for tag in form_el.find_all(["input", "textarea"]):
            inputs.append(
                {
                    "name": tag.get("name") or "",
                    "type": tag.get("type") or "text",
                    "value": tag.get("value") or "",
                }
            )
        parsed = _parse_form_dict(
            {
                "method": (form_el.get("method") or "POST").upper(),
                "action": form_el.get("action") or page_url,
                "inputs": inputs,
            },
            page_url,
            base_url,
        )
        if parsed:
            parsed["is_admin"] = is_admin_login_url(parsed["url"]) or is_admin_login_url(page_url)
            out.append(parsed)
    return out


async def _fetch_login_forms(
    http: ScopedHttpClient, url: str, base_url: str
) -> list[dict]:
    try:
        resp = await http.get(url)
    except Exception:
        return []
    if resp.status_code >= 400:
        return []
    forms = _parse_forms_from_html(resp.text or "", url, base_url)
    if forms:
        return forms
    body_l = (resp.text or "").lower()
    if any(x in body_l for x in ("password", "login", "sign in", "username")):
        return [_synthetic_admin_form(url)]
    return []


async def _baseline_failed_login(
    http: ScopedHttpClient, form: dict
) -> tuple[str, int, dict]:
    data = {
        **form["extra"],
        form["username_field"]: "webaudit_invalid_user_xyz",
        form["password_field"]: "webaudit_invalid_pass_xyz",
    }
    resp = await http.post(form["url"], data=data) if form["method"] == "POST" else await http.get(
        form["url"], params=data
    )
    return (resp.text or "").lower(), resp.status_code, dict(resp.headers)


def _format_spray_request(form: dict, user: str, password: str) -> str:
    fields = {**(form.get("extra") or {})}
    fields[form["username_field"]] = user
    fields[form["password_field"]] = password
    q = "&".join(f"{k}={v}" for k, v in fields.items())
    return f"{form['method']} {form['url']}\n{q}"


def _format_spray_response(resp, *, fail_status: int, fail_body_len: int) -> str:
    body = resp.text or ""
    loc = resp.headers.get("location") or ""
    cookies = bool(resp.headers.get("set-cookie"))
    return (
        f"HTTP {resp.status_code}\n"
        f"Location: {loc or '(none)'}\n"
        f"Set-Cookie: {cookies}\n"
        f"Body length: {len(body)} (baseline failed login ~{fail_body_len})\n"
        f"Body preview:\n{(body[:600] + '…') if len(body) > 600 else body}"
    )


async def _spray_form(
    http: ScopedHttpClient,
    form: dict,
    creds: list[tuple[str, str]],
    *,
    safe_mode: bool,
    max_attempts: int,
    config: dict | None = None,
) -> ScanFinding | None:
    config = config or {}
    try:
        fail_body, fail_status, _ = await _baseline_failed_login(http, form)
    except Exception:
        return None
    fail_body_len = len(fail_body)

    attempts_log: list[dict] = []
    success_pair: tuple[str, str] | None = None
    is_admin = bool(form.get("is_admin"))
    total = min(max_attempts, len(creds))
    progress_every = int(config.get("credential_progress_every") or 40)

    for idx, (user, password) in enumerate(creds[:max_attempts], start=1):
        data = {
            **form["extra"],
            form["username_field"]: user,
            form["password_field"]: password,
        }
        try:
            if form["method"] == "POST":
                resp = await http.post(form["url"], data=data)
            else:
                resp = await http.get(form["url"], params=data)
        except Exception as e:
            attempts_log.append({"user": user, "error": str(e)})
            continue

        body = (resp.text or "").lower()
        loc = (resp.headers.get("location") or "").lower()
        cookies = resp.headers.get("set-cookie", "")

        looks_success = (
            any(h in body for h in LOGIN_SUCCESS_HINTS)
            and not any(h in body for h in LOGIN_FAIL_HINTS)
        ) or (
            resp.status_code in (301, 302, 303, 307, 308)
            and "login" not in loc
            and loc
        ) or (
            resp.status_code == 200
            and fail_status == 200
            and len(body) > len(fail_body) + 80
            and not any(h in body for h in LOGIN_FAIL_HINTS)
        )

        attempts_log.append(
            {
                "username": user,
                "password": password,
                "status": resp.status_code,
                "location": loc or None,
                "cookie_set": bool(cookies),
            }
        )

        if looks_success:
            success_pair = (user, password)
            await _emit_login_progress(
                config,
                f"Possible login success ({user})",
                reasoning="Response differs from failed-login baseline.",
                command=_format_spray_request(form, user, password),
                response_summary=_format_spray_response(
                    resp, fail_status=fail_status, fail_body_len=fail_body_len
                ),
                attempt=idx,
                total=total,
                form_url=form["url"],
                username=user,
                success_candidate=True,
            )
            break

        if idx == 1 or idx % progress_every == 0 or idx == total:
            await _emit_login_progress(
                config,
                f"Login attempt {idx}/{total}",
                reasoning="Credential spray in progress.",
                command=_format_spray_request(form, user, password),
                response_summary=_format_spray_response(
                    resp, fail_status=fail_status, fail_body_len=fail_body_len
                ),
                attempt=idx,
                total=total,
                form_url=form["url"],
                username=user,
                password=password,
                status_code=resp.status_code,
            )

        await asyncio.sleep(1.5 if safe_mode else 0.8)

    if not success_pair:
        return None

    user, password = success_pair
    title = (
        "Default credentials on admin login"
        if is_admin
        else "Default credentials accepted on login form"
    )
    return ScanFinding(
        title=title,
        category="weak-credentials",
        severity="critical",
        description=(
            f"Login at {form['url']} accepted username/password "
            f"'{user}' / '{password}' (verified against failed-login baseline)."
        ),
        evidence={
            "attack_type": "credential_spray",
            "admin_login": is_admin,
            "url": form["url"],
            "username": user,
            "password": password,
            "attempts": attempts_log,
            "confirmed": True,
            "proof": f"Successful auth with {user}:{password}",
        },
        reproduction_steps=[
            f"POST {form['url']}",
            f"{form['username_field']}={user}&{form['password_field']}={password}",
        ],
        confirmed=True,
    )


def _is_wordpress_site(endpoints: list, base_url: str) -> bool:
    if is_admin_login_url(base_url) and "wp-" in base_url:
        return True
    for ep in endpoints:
        url = (getattr(ep, "url", "") or "").lower()
        if "wp-login" in url or "wp-content" in url or "wp-json" in url:
            return True
    return False


def _resolve_wordlist_paths(config: dict | None) -> tuple[str | None, str | None]:
    user_path, pass_path, _mode = resolve_credential_paths(config)
    return user_path, pass_path


def _build_spray_credentials(
    config: dict | None,
    discovered: list[str],
    *,
    safe_mode: bool,
) -> tuple[list[tuple[str, str]], dict]:
    """Merge discovered usernames + file wordlists; cartesian login × password."""
    meta: dict = {"discovered_usernames": discovered[:30]}
    mode = resolve_credential_wordlist_mode(config)
    user_path, pass_path = _resolve_wordlist_paths(config)
    file_users, file_passwords = load_credential_wordlists(user_path, pass_path)
    meta["wordlist_mode"] = mode
    meta["wordlist_users"] = len(file_users)
    meta["wordlist_passwords"] = len(file_passwords)
    meta["wordlist_users_path"] = user_path
    meta["wordlist_passwords_path"] = pass_path

    merged_users: list[str] = []
    seen: set[str] = set()
    for u in discovered + list(file_users):
        ul = u.lower().strip()
        if not ul or ul in seen:
            continue
        seen.add(ul)
        merged_users.append(ul)

    cfg = config or {}
    if mode == "top500":
        full_wordlist = False
        max_total = int(
            cfg.get(
                "credential_max_attempts",
                settings.credential_max_attempts_top500,
            )
        )
        if safe_mode:
            max_total = min(max_total, settings.credential_max_attempts_safe)
        max_users = int(
            cfg.get(
                "credential_max_usernames",
                settings.credential_max_usernames_top500,
            )
        )
        n_users = max(1, min(max_users, len(merged_users) if merged_users else len(file_users) or 1))
        max_pw = int(
            cfg.get(
                "credential_max_passwords_per_user",
                min(
                    len(file_passwords) or 500,
                    max(1, (max_total + n_users - 1) // n_users),
                ),
            )
        )
        meta["max_attempts_cap"] = max_total
        meta["max_usernames_cap"] = max_users
    else:
        full_wordlist = bool(cfg.get("credential_full_wordlist"))
        max_users = int(cfg.get("credential_max_usernames", settings.credential_max_usernames))
        max_pw = int(
            cfg.get(
                "credential_max_passwords_per_user",
                settings.credential_max_passwords_per_user,
            )
        )
        if full_wordlist and not safe_mode:
            max_pw = 0
        max_total = int(
            cfg.get(
                "credential_max_attempts",
                settings.credential_max_attempts_safe
                if safe_mode
                else settings.credential_max_attempts_full,
            )
        )
        if full_wordlist and not safe_mode:
            max_total = 0

    users_for_spray = merged_users if merged_users else list(file_users)
    if file_passwords and users_for_spray:
        pairs = build_credential_pairs(
            users_for_spray,
            list(file_passwords),
            max_usernames=max_users,
            max_passwords_per_user=max_pw,
            max_total=max_total,
        )
        meta["spray_mode"] = "wordlist_cartesian"
        meta["pairs_built"] = len(pairs)
        meta["usernames_in_spray"] = len(users_for_spray[:max_users])
        return pairs, meta

    meta["spray_mode"] = "builtin"
    return [], meta


async def attack_login_forms(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
    *,
    safe_mode: bool = True,
    max_attempts_per_form: int | None = None,
    config: dict | None = None,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    wp = _is_wordpress_site(endpoints, base_url)
    discovery = await enumerate_usernames(
        http, base_url, endpoints, is_wordpress=wp
    )
    findings.extend(discovery.findings)
    await _emit_login_progress(
        config,
        f"Usernames harvested: {len(discovery.usernames)}",
        reasoning=(
            "Collect logins from WordPress REST, ?author=, /author/ pages, blog bylines; "
            "generate FIO/login variants for spray."
        ),
        usernames=discovery.usernames[:15],
        wordpress=wp,
    )

    wordlist_pairs, spray_meta = _build_spray_credentials(
        config, discovery.usernames, safe_mode=safe_mode
    )

    forms = _find_login_forms(endpoints, base_url)

    seen_keys: set[str] = {f"{f['url']}:{f['username_field']}:{f['password_field']}" for f in forms}

    for admin_url in _discover_admin_login_urls(endpoints, base_url)[:8]:
        fetched = await _fetch_login_forms(http, admin_url, base_url)
        for form in fetched:
            key = f"{form['url']}:{form['username_field']}:{form['password_field']}"
            if key in seen_keys:
                continue
            seen_keys.add(key)
            form["is_admin"] = True
            forms.append(form)

    if not forms:
        await _emit_login_progress(config, "No login forms found for spray", forms=0)
        return findings

    admin_forms = [f for f in forms if f.get("is_admin")]
    regular_forms = [f for f in forms if not f.get("is_admin")]

    wl_mode = spray_meta.get("wordlist_mode") or resolve_credential_wordlist_mode(config)
    est_per_form = 0
    if wordlist_pairs:
        full_wl = wl_mode == "full" and bool((config or {}).get("credential_full_wordlist"))
        if wl_mode == "top500":
            cap = len(wordlist_pairs)
        elif full_wl and not safe_mode:
            cap = len(wordlist_pairs)
        else:
            cap = min(
                max_attempts_per_form
                or (
                    settings.credential_max_attempts_full
                    if not safe_mode
                    else settings.credential_max_attempts_safe
                ),
                len(wordlist_pairs),
            )
        est_per_form = cap
    est_total = est_per_form * max(len(admin_forms[:6]) + len(regular_forms[:5]), 1)

    await _emit_login_progress(
        config,
        f"Login spray started — {len(forms)} form(s)",
        reasoning=(
            f"Словарь: {wl_mode} ({spray_meta.get('wordlist_passwords', '?')} паролей). "
            "Сравнение каждого ответа с baseline неудачного входа. "
            f"Оценка попыток на проход: ~{est_total}."
        ),
        command=f"Forms: {', '.join(f['url'] for f in forms[:4])}{'…' if len(forms) > 4 else ''}",
        response_summary=(
            f"Режим словаря: {wl_mode}\n"
            f"Файл паролей: {spray_meta.get('wordlist_passwords_path', '?')}\n"
            f"Пар логин×пароль: {spray_meta.get('pairs_built', len(wordlist_pairs))}\n"
            f"Пользователей в spray: {spray_meta.get('usernames_in_spray', '?')}\n"
            "В Live — события «Login attempt N/M» с запросом и ответом HTTP."
        ),
        forms=[f["url"] for f in forms[:8]],
        wordlist_pairs=len(wordlist_pairs),
        spray_mode=spray_meta.get("spray_mode"),
        total_attempts_est=est_total,
    )

    default_max = 5 if safe_mode else 12
    admin_max = 8 if safe_mode else 20
    use_wordlists = bool(wordlist_pairs)

    async def spray(form: dict, *, admin: bool) -> ScanFinding | None:
        if wordlist_pairs:
            creds = wordlist_pairs
            mode = spray_meta.get("wordlist_mode") or resolve_credential_wordlist_mode(config)
            full_wl = mode == "full" and bool((config or {}).get("credential_full_wordlist"))
            if mode == "top500" or (full_wl and not safe_mode):
                cap = len(wordlist_pairs)
            else:
                cap = max_attempts_per_form or (
                    settings.credential_max_attempts_safe
                    if safe_mode
                    else settings.credential_max_attempts_full
                )
        else:
            creds = (
                (SAFE_CREDENTIALS if safe_mode else ADMIN_CREDENTIALS)
                if admin
                else (SAFE_CREDENTIALS if safe_mode else EXTENDED_CREDENTIALS)
            )
            cap = max_attempts_per_form or (admin_max if admin else default_max)
        hit = await _spray_form(
            http, form, creds, safe_mode=safe_mode, max_attempts=cap, config=config
        )
        if hit and use_wordlists:
            hit.evidence = {**hit.evidence, **spray_meta}
        return hit

    for form in admin_forms[:6]:
        hit = await spray(form, admin=True)
        if hit:
            findings.append(hit)

    for form in regular_forms[:5]:
        hit = await spray(form, admin=False)
        if hit:
            findings.append(hit)

    login_hits = [f for f in findings if f.category == "weak-credentials" and f.confirmed]
    if forms and not login_hits:
        admin_tested = [f["url"] for f in admin_forms[:6]]
        pairs_note = (
            f"{len(wordlist_pairs)} wordlist pairs"
            if use_wordlists
            else str(len(ADMIN_CREDENTIALS if not safe_mode else SAFE_CREDENTIALS))
        )
        findings.append(
            ScanFinding(
                title=f"Login spray completed ({len(forms)} forms, no success)",
                category="credential-test",
                severity="info",
                description=(
                    "Tested with usernames from site enumeration + wordlist file, "
                    "passwords from wordlist file."
                ),
                evidence={
                    "attack_type": "credential_spray",
                    "admin_urls_tested": admin_tested,
                    "forms_tested": [f["url"] for f in forms[:8]],
                    "pairs_tried": pairs_note,
                    "discovered_usernames": discovery.usernames[:25],
                    **spray_meta,
                    "confirmed": False,
                },
                confirmed=False,
            )
        )

    return findings
