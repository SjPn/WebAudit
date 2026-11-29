"""Map findings to manual checklist items from METHODOLOGY."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

CHECKLIST_FILE = Path(__file__).resolve().parents[3] / "data" / "methodology" / "web_checklist.json"

# (keywords in title+category) -> section titles to pull items from
RULES: list[tuple[tuple[str, ...], tuple[str, ...]]] = [
    (("sqli", "sql injection", "sql"), ("Input handling", "Authentication")),
    (("xss", "cross-site"), ("Input handling",)),
    (("ssrf", "server-side"), ("Input handling",)),
    (("lfi", "path traversal", "file inclusion", "directory traversal"), ("Input handling", "Profile/Account details")),
    (("command injection", "rce", "os command"), ("Input handling",)),
    (("xxe", "xml"), ("Input handling",)),
    (("ssti", "template"), ("Input handling",)),
    (("nosql", "mongodb"), ("Input handling",)),
    (("open redirect", "redirect"), ("Input handling", "Authentication")),
    (("csrf",), ("Session",)),
    (("cors",), ("Small scope", "Input handling")),
    (("idor", "access control", "authorization"), ("Profile/Account details", "Session")),
    (("auth", "login", "credential", "password", "session"), ("Authentication", "Session", "Registration")),
    (("upload", "file"), ("Profile/Account details",)),
    (("header", "crlf"), ("Input handling",)),
    (("secret", ".env", "exposed", "hardcoded"), ("Small scope",)),
    (("admin", "wp-admin", "login panel"), ("Small scope", "Authentication")),
]


@lru_cache(maxsize=1)
def _sections_by_title() -> dict[str, list[str]]:
    if not CHECKLIST_FILE.is_file():
        return {}
    data = json.loads(CHECKLIST_FILE.read_text(encoding="utf-8"))
    out: dict[str, list[str]] = {}
    for sec in data.get("sections") or []:
        title = sec.get("title") or ""
        out[title.lower()] = list(sec.get("items") or [])
    return out


def _normalize_title(title: str) -> str:
    return re.sub(r"\s+", " ", title.strip().lower())


def checklist_for_finding(
    finding: dict[str, Any],
    *,
    max_items: int = 12,
    target_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return {sections, items, summary, concrete_steps}."""
    from app.knowledge.manual_followup import (
        concrete_followup_for_finding,
        scanner_context_for_finding,
        summarize_concrete_steps,
    )

    concrete_steps = concrete_followup_for_finding(finding)
    context_note = scanner_context_for_finding(finding)
    blob = " ".join(
        [
            str(finding.get("title") or ""),
            str(finding.get("category") or ""),
            str(finding.get("description") or ""),
        ]
    ).lower()

    sections_map = _sections_by_title()
    matched_keys: list[str] = []
    display_titles: dict[str, str] = {}
    for keywords, section_names in RULES:
        if any(kw in blob for kw in keywords):
            for name in section_names:
                key = _normalize_title(name)
                if key not in matched_keys and key in sections_map:
                    matched_keys.append(key)
                    display_titles[key] = name

    if not matched_keys:
        matched_keys = [_normalize_title("Input handling")]
        display_titles[matched_keys[0]] = "Input handling"

    result_sections: list[dict] = []
    seen: set[str] = set()
    for key in matched_keys:
        items = sections_map.get(key, [])
        picked: list[str] = []
        for item in items:
            if item in seen:
                continue
            # Filter items relevant to finding keywords
            item_l = item.lower()
            if any(kw in blob for kw in ("sqli", "xss", "ssrf", "idor", "upload", "auth", "csrf", "cors")):
                if not any(kw in item_l for kw in ("sql", "xss", "ssrf", "idor", "upload", "auth", "csrf", "cors", "injection", "fuzz")):
                    if "fuzz" not in blob and "fuzz" in item_l:
                        continue
            seen.add(item)
            picked.append(item)
            if len(picked) >= 4:
                break
        if picked:
            result_sections.append(
                {"title": display_titles.get(key, key), "items": picked}
            )

    flat = [it for s in result_sections for it in s["items"]]
    generic_summary = (
        "После автоматического скана проверьте вручную (из METHODOLOGY): "
        + "; ".join(flat[:6])
        + ("…" if len(flat) > 6 else "")
    )
    concrete_summary = summarize_concrete_steps(concrete_steps, finding=finding)
    from app.knowledge.finding_remediation import remediation_for_finding

    remediation = remediation_for_finding(finding, target_context=target_context)
    return {
        "sections": result_sections[:4],
        "items": flat[:max_items],
        "summary": concrete_summary or generic_summary,
        "context_note": context_note,
        "concrete_steps": concrete_steps,
        "methodology_summary": generic_summary if concrete_summary else None,
        "remediation": remediation,
    }
