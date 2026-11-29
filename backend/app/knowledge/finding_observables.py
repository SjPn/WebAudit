"""Extract IOCs / observables from finding evidence for SOC export."""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlparse

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def extract_observables(finding: dict[str, Any], *, scan_id: str | None = None) -> dict[str, Any]:
    ev = finding.get("evidence") or {}
    if not isinstance(ev, dict):
        ev = {}
    url = str(ev.get("request_url") or ev.get("url") or "").strip()
    parsed = urlparse(url) if url else None
    observables: list[dict[str, str]] = []

    if url:
        observables.append({"type": "url", "value": url})
    if parsed and parsed.netloc:
        observables.append({"type": "domain", "value": parsed.netloc})
    param = ev.get("parameter") or ev.get("param")
    if param:
        observables.append({"type": "http.parameter", "value": str(param)})
    payload = ev.get("payload") or ev.get("payload_used")
    if payload:
        observables.append({"type": "http.payload", "value": str(payload)[:500]})
    path = ev.get("path")
    if path:
        observables.append({"type": "uri.path", "value": str(path)})

    for ip in _IP_RE.findall(str(ev.get("preview", "")) + str(ev.get("excerpt", ""))):
        observables.append({"type": "ip", "value": ip})

    ua = (ev.get("request_headers") or {}).get("User-Agent") if isinstance(ev.get("request_headers"), dict) else None
    if ua:
        observables.append({"type": "user-agent", "value": str(ua)[:300]})

    body_sample = str(ev.get("excerpt") or ev.get("response_preview") or "")[:4096]
    if body_sample:
        observables.append(
            {
                "type": "file.hash.sha256",
                "value": hashlib.sha256(body_sample.encode("utf-8", errors="replace")).hexdigest(),
                "note": "hash of response excerpt",
            }
        )

    return {
        "scan_id": scan_id,
        "finding_id": finding.get("id"),
        "category": finding.get("category"),
        "severity": finding.get("severity"),
        "observables": observables,
        "exported_at": finding.get("created_at"),
    }
