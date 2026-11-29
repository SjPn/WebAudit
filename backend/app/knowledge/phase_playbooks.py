"""Phase goal cards for Live journal (from Vault-derived playbooks)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

PLAYBOOKS_FILE = Path(__file__).resolve().parents[3] / "data" / "knowledge" / "phase_playbooks.json"

PHASE_ALIASES: dict[str, str] = {
    "recon": "recon",
    "waf": "waf_detect",
    "waf_detect": "waf_detect",
    "crawl": "crawl",
    "dir_discovery": "dir_discovery",
    "directory_discovery": "dir_discovery",
    "security": "security",
    "security_headers": "security",
    "active": "active_exploit",
    "active_exploit": "active_exploit",
    "credential_brute": "credential_brute",
    "secrets": "secrets",
    "fuzz": "fuzz",
    "fuzz_verify": "verify",
    "verify": "verify",
    "browser": "browser",
    "oob": "oob",
}


@lru_cache(maxsize=1)
def load_phase_playbooks() -> dict[str, dict[str, Any]]:
    if not PLAYBOOKS_FILE.is_file():
        return {}
    data = json.loads(PLAYBOOKS_FILE.read_text(encoding="utf-8"))
    return {k: v for k, v in data.items() if isinstance(v, dict)}


def get_phase_playbook(phase_or_module: str) -> dict[str, Any] | None:
    key = PHASE_ALIASES.get(phase_or_module.lower().replace("-", "_"), phase_or_module)
    return load_phase_playbooks().get(key or "")


def playbook_activity_extra(phase_or_module: str) -> dict[str, Any]:
    pb = get_phase_playbook(phase_or_module)
    if not pb:
        return {}
    techniques = pb.get("techniques") or []
    return {
        "vault_playbook": {
            "goal": pb.get("goal", ""),
            "why": pb.get("why", ""),
            "techniques": techniques,
        }
    }
