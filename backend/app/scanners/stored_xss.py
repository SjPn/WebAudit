"""Stored XSS: inject unique markers, then re-fetch candidate pages for persistence."""

from __future__ import annotations

import re
import time
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urljoin, urlparse

from app.fuzzers.param_priority import should_skip_param, sort_param_names
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

OnScanProgress = Callable[[str, str, dict[str, Any]], Awaitable[None]]

# Unique per-run marker fragment; full token embeds timestamp for uniqueness.
_MARKER_PREFIX = "WEBAUDITSTXSS"

STORE_PARAM_HINTS = (
    "comment",
    "message",
    "mtxmessage",
    "body",
    "content",
    "text",
    "description",
    "title",
    "txtname",
    "name",
    "bio",
    "feedback",
    "review",
    "note",
    "post",
    "guestbook",
)

# Prefer message/body fields over short name fields (DVWA guestbook maxlength quirks).
_STORE_FIELD_PRIORITY = (
    "mtxmessage",
    "message",
    "comment",
    "body",
    "content",
    "description",
    "review",
    "feedback",
    "txtname",
    "name",
    "title",
)

VIEW_PATH_HINTS = (
    "comment",
    "guestbook",
    "feedback",
    "review",
    "post",
    "profile",
    "message",
    "forum",
    "blog",
    "xss",
    "stored",
)


def _marker() -> str:
    # Keep short — DVWA guestbook name maxlength=10; message=50.
    return f"WA{int(time.time()) % 100000:05d}"


def _payloads(marker: str) -> list[tuple[str, str]]:
    """Short-first payloads so maxlength fields still retain the marker."""
    return [
        (f"<img src=x onerror=1 id={marker}>", "img stored"),
        (f'"><svg/onload=1 id={marker}>', "svg stored"),
        (f"<script>{marker}</script>", "script stored"),
        (marker, "plain marker"),
    ]


def _pick_store_field(field_names: list[str]) -> str | None:
    lower_map = {n.lower(): n for n in field_names if n}
    for hint in _STORE_FIELD_PRIORITY:
        for low, orig in lower_map.items():
            if hint in low and _param_is_store_candidate(orig):
                return orig
    for n in field_names:
        if n and _param_is_store_candidate(n):
            return n
    return None


def _param_is_store_candidate(name: str) -> bool:
    n = name.lower()
    if should_skip_param(n):
        return False
    # Never treat auth fields as stored-XSS sinks (POST to login destroys session).
    if n in {
        "id",
        "uid",
        "user",
        "username",
        "user_name",
        "login",
        "email",
        "token",
        "csrf",
        "password",
        "pass",
        "passwd",
    }:
        return False
    return any(h in n for h in STORE_PARAM_HINTS) or n in {
        "q",
        "search",
        "query",
        "s",
        "input",
        "data",
        "mtxmessage",
        "txtname",
    }


def _is_auth_or_destructive_url(url: str) -> bool:
    ul = (url or "").lower()
    return any(
        x in ul
        for x in (
            "/login",
            "/signin",
            "/sign-in",
            "/logout",
            "/brute",
            "/setup",
            "/security.php",
            "/changepass",
            "/password",
        )
    )


def _view_urls(base_url: str, endpoints: list, inject_url: str) -> list[str]:
    """Pages that may render stored content after inject."""
    seen: set[str] = set()
    out: list[str] = []
    candidates = [inject_url, base_url.rstrip("/") + "/"]
    for ep in endpoints:
        u = getattr(ep, "url", "") or ""
        if not u:
            continue
        ul = u.lower()
        if any(h in ul for h in VIEW_PATH_HINTS):
            candidates.append(u)
    for u in candidates:
        # Strip query for list/view pages; keep path
        parsed = urlparse(u)
        clean = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        if clean not in seen:
            seen.add(clean)
            out.append(clean)
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out[:20]


async def attack_stored_xss(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
    *,
    on_progress: OnScanProgress | None = None,
    stop_check: Callable[[], bool] | None = None,
    max_injects: int = 12,
    max_views: int = 8,
) -> list[ScanFinding]:
    """Inject markers via forms/params; confirm if they persist on a later GET."""
    findings: list[ScanFinding] = []
    marker = _marker()
    injects_done = 0
    inject_meta: list[dict[str, Any]] = []

    def _store_rank(ep: Any) -> tuple[int, int, str]:
        u = (getattr(ep, "url", "") or "").lower()
        # Prefer known stored/guestbook sinks first (DVWA xss_s).
        if "xss_s" in u or "guestbook" in u or "stored" in u:
            pri = 0
        elif any(h in u for h in VIEW_PATH_HINTS):
            pri = 1
        else:
            pri = 2
        method_pri = 0 if (getattr(ep, "method", "GET") or "GET").upper() == "POST" else 1
        return (pri, method_pri, u)

    ordered = sorted(endpoints, key=_store_rank)

    for ep in ordered:
        if findings or injects_done >= max_injects or (stop_check and stop_check()):
            break
        url = getattr(ep, "url", "") or ""
        if _is_auth_or_destructive_url(url):
            continue
        # Reflected/DOM pages are not stored sinks — skip their forms.
        if "xss_r" in url.lower() or "xss_d" in url.lower():
            continue
        method = (getattr(ep, "method", "GET") or "GET").upper()
        params = dict(getattr(ep, "parameters", None) or {})
        forms = getattr(ep, "forms", None) or []

        # Form-based inject
        for form in forms[:2]:
            if findings or injects_done >= max_injects or (stop_check and stop_check()):
                break
            action = form.get("action") or url
            if action and not action.startswith("http"):
                action = urljoin(base_url.rstrip("/") + "/", action.lstrip("/"))
            if not action.endswith("/") and "xss_s" in action.lower():
                action = action + "/"
            if _is_auth_or_destructive_url(action or ""):
                continue
            if "xss_r" in action.lower() or "xss_d" in action.lower():
                continue
            fields = form.get("fields") or form.get("inputs") or []
            names = [f.get("name") or "" for f in fields if f.get("name")]
            # Prefer message/body over short name fields; never click Clear.
            store_field = _pick_store_field(
                [n for n in names if "clear" not in n.lower() and "btnclear" not in n.lower()]
            )
            if not store_field or not action:
                continue
            payload, label = _payloads(marker)[0]
            # For very short name fields use plain marker only.
            if "name" in store_field.lower() and "message" not in store_field.lower():
                payload = marker if len(marker) <= 10 else marker[:10]
                label = "short name marker"
            data: dict[str, str] = {}
            for f in fields:
                name = f.get("name") or ""
                if not name:
                    continue
                if "clear" in name.lower():
                    continue
                ftype = (f.get("type") or "text").lower()
                if ftype in ("password", "file"):
                    continue
                if ftype == "hidden" or "csrf" in name.lower() or "token" in name.lower():
                    data[name] = f.get("value") or ""
                    continue
                if name == store_field:
                    data[name] = payload
                elif ftype == "submit":
                    # Keep Sign / Submit button value so servers that require it succeed.
                    if "sign" in name.lower() or "submit" in (f.get("value") or "").lower():
                        data[name] = f.get("value") or "Sign Guestbook"
                else:
                    data[name] = f.get("value") or "wa"
            # Also put a short marker into companion name field if present.
            for n in names:
                if n != store_field and "name" in n.lower() and n not in data:
                    data[n] = marker[:10]
            if on_progress:
                await on_progress(
                    "stored_xss",
                    f"Stored XSS inject «{label}» → `{store_field}` @ {action[:80]}",
                    {"url": action, "parameter": store_field, "marker": marker, "payload": payload},
                )
            try:
                post_resp = await http.post(action, data=data)
                injects_done += 1
                inject_meta.append(
                    {
                        "url": action,
                        "param": store_field,
                        "method": "POST",
                        "via": "form",
                        "label": label,
                        "payload": payload,
                    }
                )
                # Immediate confirm on the POST response / same URL (guestbook pattern).
                for body_src, view_url in (
                    (post_resp.text or "", action),
                    (None, action),
                ):
                    body = body_src
                    if body is None:
                        try:
                            body = (await http.get(action)).text or ""
                        except Exception:
                            continue
                    if marker in body and (
                        f"id={marker}" in body
                        or f"<img" in body.lower()
                        or "<svg" in body.lower()
                        or "<script" in body.lower()
                    ):
                        findings.append(
                            ScanFinding(
                                title=f"Stored XSS confirmed in `{store_field}` @ {action[:80]}",
                                category="xss",
                                severity="high",
                                description=(
                                    "Unique XSS marker persisted in guestbook/view response "
                                    "after form inject — stored XSS."
                                ),
                                evidence={
                                    "attack_type": "stored_xss",
                                    "marker": marker,
                                    "view_url": view_url,
                                    "parameter": store_field,
                                    "payload": payload,
                                    "unescaped_markup": True,
                                    "injects": inject_meta[-1:],
                                    "response_preview": body[:500],
                                    "confirmed": True,
                                },
                                reproduction_steps=[
                                    f"POST {action} with {store_field}={payload}",
                                    f"GET {action} and confirm marker {marker} in HTML",
                                ],
                                confirmed=True,
                            )
                        )
                        return findings
            except Exception:
                continue

        # Param-based inject (GET/POST query or body) — skip pure reflected pages.
        if "xss_r" in url.lower() or "xss_d" in url.lower():
            continue
        store_params = [p for p in sort_param_names(list(params.keys())) if _param_is_store_candidate(p)]
        for pname in store_params[:2]:
            if injects_done >= max_injects or (stop_check and stop_check()):
                break
            payload, label = _payloads(marker)[0]
            test = dict(params)
            test[pname] = payload
            if on_progress:
                await on_progress(
                    "stored_xss",
                    f"Stored XSS inject «{label}» → `{pname}`",
                    {"url": url, "parameter": pname, "marker": marker},
                )
            try:
                if method == "POST":
                    await http.post(url, data=test)
                else:
                    from app.fuzzers.engine import FuzzEngine

                    await http.get(FuzzEngine._build_url(url, test))
                injects_done += 1
                inject_meta.append(
                    {"url": url, "param": pname, "method": method, "via": "param", "label": label}
                )
            except Exception:
                continue

    if findings or not inject_meta:
        return findings

    # Fallback: re-fetch view pages looking for unescaped marker / payload
    views = _view_urls(base_url, endpoints, inject_meta[0]["url"])
    marker_re = re.compile(re.escape(marker))
    dangerous_re = re.compile(
        rf"(?:<img[^>]*{re.escape(marker)}|<svg[^>]*{re.escape(marker)}|"
        rf"<script[^>]*>[^<]*{re.escape(marker)}|onerror=[^>]*{re.escape(marker)})",
        re.I,
    )

    for view_url in views[:max_views]:
        if stop_check and stop_check():
            break
        try:
            resp = await http.get(view_url)
        except Exception:
            continue
        body = resp.text or ""
        if not marker_re.search(body):
            continue
        unescaped = bool(dangerous_re.search(body)) or (
            f"id={marker}" in body and ("<img" in body.lower() or "<svg" in body.lower())
        )
        findings.append(
            ScanFinding(
                title=f"Stored XSS indicator — marker persisted on {view_url[:80]}",
                category="xss",
                severity="high" if unescaped else "medium",
                description=(
                    "Unique XSS marker injected earlier still appears in a later response. "
                    + (
                        "Markup context looks unescaped (stored XSS likely)."
                        if unescaped
                        else "Marker present — verify escaping manually."
                    )
                ),
                evidence={
                    "attack_type": "stored_xss",
                    "marker": marker,
                    "view_url": view_url,
                    "status": resp.status_code,
                    "unescaped_markup": unescaped,
                    "injects": inject_meta[:8],
                    "response_preview": body[:500],
                    "confirmed": unescaped,
                },
                reproduction_steps=[
                    f"Inject payload containing {marker} via: {inject_meta[0]}",
                    f"GET {view_url}",
                    "Confirm marker / markup in HTML",
                ],
                confirmed=unescaped,
            )
        )
        break

    return findings
