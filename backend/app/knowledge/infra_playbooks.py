"""AD / cloud / mobile follow-up hints from Vault-derived JSON."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

PLAYBOOKS_FILE = Path(__file__).resolve().parents[3] / "data" / "knowledge" / "infra_playbooks.json"


@lru_cache(maxsize=1)
def load_infra_playbooks() -> dict:
    if not PLAYBOOKS_FILE.is_file():
        return {"domains": []}
    return json.loads(PLAYBOOKS_FILE.read_text(encoding="utf-8"))


def hints_for_finding(finding: dict) -> list[dict]:
    """Return matching infra domain playbooks for a web finding."""
    blob = " ".join(
        [
            str(finding.get("title") or ""),
            str(finding.get("category") or ""),
            str(finding.get("description") or ""),
        ]
    ).lower()
    playbooks = load_infra_playbooks()
    out: list[dict] = []
    for domain in playbooks.get("domains") or []:
        keywords = domain.get("keywords") or []
        if any(kw in blob for kw in keywords):
            out.append(domain)
    return out[:3]
