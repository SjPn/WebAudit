"""Group similar findings — one fix, many URLs."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse


def _normalize_title(title: str) -> str:
    t = title.lower().strip()
    t = re.sub(r"\[(?:verified|re-verified|reverified|downgraded|unconfirmed)\]\s*", "", t, flags=re.I)
    t = re.sub(r"https?://\S+", "", t)
    t = re.sub(r"\b\d+\b", "N", t)
    t = re.sub(r"\s+", " ", t)
    return t[:120]


def group_key(finding: dict[str, Any]) -> str:
    cat = str(finding.get("category") or "").lower()
    title = _normalize_title(str(finding.get("title") or ""))
    return f"{cat}|{title}"


def _urls_for(finding: dict[str, Any]) -> list[str]:
    ev = finding.get("evidence") or {}
    urls: list[str] = []
    for key in ("request_url", "url"):
        u = ev.get(key)
        if u and str(u) not in urls:
            urls.append(str(u))
    path = ev.get("path")
    if path and not urls:
        urls.append(str(path))
    return urls


def group_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        if f.get("false_positive") or f.get("triage_status") == "false_positive":
            continue
        buckets.setdefault(group_key(f), []).append(f)

    groups: list[dict[str, Any]] = []
    for key, items in buckets.items():
        if len(items) < 2:
            continue
        items_sorted = sorted(items, key=lambda x: str(x.get("severity", "")), reverse=True)
        lead = items_sorted[0]
        all_urls: list[str] = []
        for it in items:
            for u in _urls_for(it):
                if u not in all_urls:
                    all_urls.append(u)
        groups.append(
            {
                "group_key": key,
                "category": lead.get("category"),
                "title_pattern": lead.get("title"),
                "count": len(items),
                "finding_ids": [str(i.get("id")) for i in items if i.get("id")],
                "severities": sorted({str(i.get("severity", "")) for i in items}),
                "urls": all_urls[:20],
                "shared_fix_note": (
                    f"Один тип исправления закрывает {len(items)} находок на разных URL — "
                    "не нужно заводить отдельный тикет на каждый."
                ),
            }
        )
    groups.sort(key=lambda g: (-g["count"], g.get("category") or ""))
    return groups


def duplicate_group_for_finding(
    finding: dict[str, Any],
    scan_findings: list[dict[str, Any]],
) -> dict[str, Any] | None:
    key = group_key(finding)
    siblings = [
        f
        for f in scan_findings
        if group_key(f) == key
        and f.get("id") != finding.get("id")
        and not f.get("false_positive")
        and f.get("triage_status") != "false_positive"
    ]
    if not siblings:
        return None
    all_items = [finding, *siblings]
    urls: list[str] = []
    for it in all_items:
        for u in _urls_for(it):
            if u not in urls:
                urls.append(u)
    return {
        "group_key": key,
        "count": len(all_items),
        "sibling_ids": [str(s.get("id")) for s in siblings if s.get("id")],
        "urls": urls[:15],
        "shared_fix_note": (
            f"Ещё {len(siblings)} похожих находок в этом скане — "
            "скорее всего достаточно одного исправления в коде/конфиге."
        ),
    }
