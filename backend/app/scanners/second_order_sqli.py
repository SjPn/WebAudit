"""Second-order SQLi heuristics: write marker, read elsewhere for SQL errors / data use."""

from __future__ import annotations

import re
import time
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urljoin

from app.fuzzers.param_priority import should_skip_param, sort_param_names
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

OnScanProgress = Callable[[str, str, dict[str, Any]], Awaitable[None]]

_SQL_ERRORS = re.compile(
    r"(sql syntax|mysql_|mysqli_|pg_query|ora-\d{5}|sqlite3?\.|odbc|unclosed quotation|"
    r"syntax error.*query|you have an error in your sql)",
    re.I,
)

_WRITE_HINTS = (
    "comment",
    "message",
    "mtxmessage",
    "body",
    "content",
    "title",
    "name",
    "txtname",
    "bio",
    "note",
    "review",
    "feedback",
)

_VIEW_HINTS = ("guestbook", "comment", "profile", "search", "list", "view", "post", "xss_s", "sqli")


def _marker() -> str:
    return f"WA2SQ{int(time.time()) % 100000:05d}"


def _write_payloads(marker: str) -> list[str]:
    return [
        f"{marker}'",
        f"{marker}\"",
        f"1;{marker}",
        marker,
    ]


def _is_write_param(name: str) -> bool:
    n = name.lower()
    if should_skip_param(n) or n in {"password", "pass", "csrf", "token"}:
        return False
    return any(h in n for h in _WRITE_HINTS)


async def attack_second_order_sqli(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
    *,
    on_progress: OnScanProgress | None = None,
    stop_check: Callable[[], bool] | None = None,
    max_writes: int = 8,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    marker = _marker()
    writes: list[dict[str, Any]] = []

    ordered = sorted(
        endpoints,
        key=lambda ep: (
            0 if any(h in (getattr(ep, "url", "") or "").lower() for h in _VIEW_HINTS) else 1,
            0 if (getattr(ep, "method", "GET") or "GET").upper() == "POST" else 1,
        ),
    )

    for ep in ordered:
        if len(writes) >= max_writes or (stop_check and stop_check()):
            break
        url = getattr(ep, "url", "") or ""
        forms = getattr(ep, "forms", None) or []
        params = dict(getattr(ep, "parameters", None) or {})

        for form in forms[:2]:
            if len(writes) >= max_writes:
                break
            action = form.get("action") or url
            if action and not str(action).startswith("http"):
                action = urljoin(base_url.rstrip("/") + "/", str(action).lstrip("/"))
            fields = form.get("fields") or form.get("inputs") or []
            names = [f.get("name") for f in fields if f.get("name")]
            target = next((n for n in names if n and _is_write_param(n)), None)
            if not target or not action:
                continue
            payload = _write_payloads(marker)[0]
            data = {}
            for f in fields:
                n = f.get("name") or ""
                if not n or "clear" in n.lower():
                    continue
                if n == target:
                    data[n] = payload
                elif (f.get("type") or "").lower() == "submit" and "sign" in n.lower():
                    data[n] = f.get("value") or "Submit"
                elif (f.get("type") or "").lower() == "hidden":
                    data[n] = f.get("value") or ""
                else:
                    data[n] = f.get("value") or "wa"
            if on_progress:
                await on_progress(
                    "second_order_sqli",
                    f"Second-order SQLi write → `{target}`",
                    {"url": action, "parameter": target, "marker": marker},
                )
            try:
                await http.post(action, data=data)
                writes.append({"url": action, "param": target, "payload": payload})
            except Exception:
                continue

        for pname in sort_param_names(list(params.keys())):
            if len(writes) >= max_writes:
                break
            if not _is_write_param(pname):
                continue
            payload = _write_payloads(marker)[0]
            test = dict(params)
            test[pname] = payload
            try:
                from app.fuzzers.engine import FuzzEngine

                await http.get(FuzzEngine._build_url(url, test))
                writes.append({"url": url, "param": pname, "payload": payload})
            except Exception:
                continue

    if not writes:
        return findings

    views: list[str] = []
    for ep in endpoints:
        u = getattr(ep, "url", "") or ""
        if any(h in u.lower() for h in _VIEW_HINTS):
            views.append(u)
    views = list(dict.fromkeys(views + [w["url"] for w in writes]))[:12]

    for view in views:
        if stop_check and stop_check():
            break
        try:
            resp = await http.get(view)
        except Exception:
            continue
        body = resp.text or ""
        sql_err = bool(_SQL_ERRORS.search(body))
        marker_hit = marker in body
        if not sql_err and not marker_hit:
            continue
        findings.append(
            ScanFinding(
                title=(
                    f"Second-order SQLi indicator on {view[:80]}"
                    if sql_err
                    else f"Second-order data use of marker on {view[:80]}"
                ),
                category="sqli",
                severity="high" if sql_err else "medium",
                description=(
                    "Marker written earlier appears on a later read, or SQL error surfaces — "
                    "possible second-order SQL injection. Verify manually."
                ),
                evidence={
                    "attack_type": "second_order_sqli",
                    "marker": marker,
                    "view_url": view,
                    "sql_error": sql_err,
                    "writes": writes[:6],
                    "response_preview": body[:400],
                    "confirmed": sql_err,
                },
                reproduction_steps=[
                    f"Write payload containing {marker} via {writes[0]}",
                    f"GET {view}",
                    "Look for SQL errors or unsanitized marker in query context",
                ],
                confirmed=sql_err,
            )
        )
        break
    return findings
