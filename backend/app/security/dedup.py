"""Duplicate finding suppression (CyberStrike session dedup pattern)."""

from __future__ import annotations

import hashlib
import json


def finding_fingerprint(
    *,
    category: str,
    title: str,
    evidence: dict | None = None,
) -> str:
    """Stable key: same endpoint + attack vector => one finding."""
    ev = evidence or {}
    url = str(ev.get("url") or ev.get("request_url") or "")
    param = str(ev.get("param") or ev.get("parameter") or ev.get("param_name") or "")
    attack = str(ev.get("attack_type") or ev.get("payload_type") or "")
    raw = json.dumps(
        {
            "category": category.lower(),
            "url": url.split("?")[0],
            "param": param,
            "attack": attack,
            "title_norm": title.lower()[:120],
        },
        sort_keys=True,
    )
    return hashlib.sha256(raw.encode()).hexdigest()[:32]
