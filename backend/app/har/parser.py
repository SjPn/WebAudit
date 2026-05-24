"""Parse HAR 1.2 files (HackBrowser / Burp export) into endpoint records."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any


@dataclass
class HarEntry:
    method: str
    url: str
    request_headers: dict[str, str]
    request_body: str | None
    response_status: int
    response_headers: dict[str, str]
    cookies: dict[str, str] = field(default_factory=dict)


def _headers_list_to_dict(items: list[dict]) -> dict[str, str]:
    out: dict[str, str] = {}
    for h in items or []:
        name = h.get("name", "")
        value = h.get("value", "")
        if name:
            out[name.lower()] = value
    return out


def parse_har(content: bytes | str) -> list[HarEntry]:
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="replace")
    data = json.loads(content)
    log = data.get("log") or data
    entries = log.get("entries") or []
    result: list[HarEntry] = []

    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = req.get("url", "")
        if not url or url.startswith("data:"):
            continue
        method = (req.get("method") or "GET").upper()
        req_headers = _headers_list_to_dict(req.get("headers"))
        resp_headers = _headers_list_to_dict(resp.get("headers"))
        body = req.get("postData", {}).get("text") if req.get("postData") else None

        cookies: dict[str, str] = {}
        for c in req.get("cookies") or []:
            if c.get("name"):
                cookies[c["name"]] = c.get("value", "")

        result.append(
            HarEntry(
                method=method,
                url=url,
                request_headers=req_headers,
                request_body=body,
                response_status=int(resp.get("status") or 0),
                response_headers=resp_headers,
                cookies=cookies,
            )
        )
    return result


def har_to_endpoints(entries: list[HarEntry]) -> list[dict[str, Any]]:
    """Shape for Endpoint model seeding."""
    seen: set[str] = set()
    out: list[dict] = []
    for e in entries:
        key = f"{e.method}:{e.url.split('?')[0]}"
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "url": e.url,
                "method": e.method,
                "discovered_via": "har_import",
                "tags": ["har"],
                "parameters": {},
                "forms": [],
            }
        )
    return out
