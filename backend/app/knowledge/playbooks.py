"""Load machine writeup commands (curl/ffuf/sqlmap) for Live hints."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

REPO_DATA = Path(__file__).resolve().parents[3] / "data"
PLAYBOOKS_FILE = REPO_DATA / "playbooks" / "machine_commands.json"


@lru_cache(maxsize=1)
def load_playbooks() -> dict:
    if not PLAYBOOKS_FILE.is_file():
        return {"commands": [], "count": 0}
    data = json.loads(PLAYBOOKS_FILE.read_text(encoding="utf-8"))
    commands = data.get("commands") or []
    return {"commands": commands, "count": len(commands)}


def playbooks_for_tool(tool: str | None = None, *, limit: int = 12) -> list[dict]:
    """Return sample commands, optionally filtered by tool name."""
    all_cmds = load_playbooks()["commands"]
    if tool:
        t = tool.lower()
        filtered = [c for c in all_cmds if c.get("tool") == t]
    else:
        filtered = all_cmds
    return filtered[:limit]
