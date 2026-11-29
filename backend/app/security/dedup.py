"""Duplicate finding suppression (CyberStrike session dedup pattern)."""

from __future__ import annotations

import hashlib
import json
import re

# Collapse across URLs: one finding per vuln class (+ param), URLs merged into evidence.
_COLLAPSE_ACROSS_URLS = frozenset(
    {
        "sqli",
        "xss",
        "ssti",
        "ssrf",
        "lfi",
        "path_traversal",
        "path-traversal",
        "command_injection",
        "xxe",
        "open_redirect",
        "sensitive-data",
        "csrf",
        "security-headers",
        "clickjacking",
        "auth-bypass",
    }
)


def _norm_title(title: str) -> str:
    t = title.lower().strip()
    t = re.sub(r"\[(?:verified|re-verified|reverified|downgraded|unconfirmed)\]\s*", "", t, flags=re.I)
    t = re.sub(r"https?://\S+", "", t)
    t = re.sub(r"\b\d+\b", "N", t)
    t = re.sub(r"\s+", " ", t)
    return t[:120]


def finding_fingerprint(
    *,
    category: str,
    title: str,
    evidence: dict | None = None,
) -> str:
    """Stable key: same attack vector => one finding (URLs may collapse)."""
    ev = evidence or {}
    cat = (category or "").lower()
    param = str(ev.get("param") or ev.get("parameter") or ev.get("param_name") or "")
    attack = str(ev.get("attack_type") or ev.get("payload_type") or ev.get("probe") or "")
    pattern = str(ev.get("pattern_name") or "")
    if cat in _COLLAPSE_ACROSS_URLS:
        url = ""
    else:
        url = str(ev.get("url") or ev.get("request_url") or "").split("?")[0]
    raw = json.dumps(
        {
            "category": cat,
            "url": url,
            "param": param,
            "attack": attack,
            "pattern": pattern,
            "title_norm": _norm_title(title),
        },
        sort_keys=True,
    )
    return hashlib.sha256(raw.encode()).hexdigest()[:32]
