"""Web pentest checklist (post-DAST manual steps)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

CHECKLIST_FILE = Path(__file__).resolve().parents[3] / "data" / "methodology" / "web_checklist.json"


@lru_cache(maxsize=1)
def load_web_checklist() -> dict:
    if not CHECKLIST_FILE.is_file():
        return {"sections": [], "source": None}
    return json.loads(CHECKLIST_FILE.read_text(encoding="utf-8"))


def checklist_for_phase(phase: str | None) -> list[dict]:
    """Map scan phase to relevant checklist sections."""
    data = load_web_checklist()
    sections = data.get("sections") or []
    if not phase:
        return sections

    phase_l = phase.lower().replace("-", " ")
    keys: list[str] = []
    if phase_l in ("fuzz", "active", "active_exploit", "verify"):
        keys = ["input handling", "authentication", "session"]
    elif phase_l in ("secrets", "dir_discovery", "crawl", "recon"):
        keys = ["small scope"]
    elif phase_l in ("security", "browser"):
        keys = ["input handling", "profile", "registration"]
    else:
        return []

    out: list[dict] = []
    for sec in sections:
        title_l = sec.get("title", "").lower()
        if any(k in title_l for k in keys):
            out.append(sec)
    return out if out else sections[:2]
