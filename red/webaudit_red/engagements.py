"""In-memory engagement store (persist transcript to disk)."""

from __future__ import annotations

import json
from pathlib import Path

from webaudit_red.agent.loop import EngagementState
from webaudit_red.config import get_settings

_store: dict[str, EngagementState] = {}


def save(state: EngagementState) -> None:
    _store[state.id] = state
    settings = get_settings()
    settings.engagements_dir.mkdir(parents=True, exist_ok=True)
    path = settings.engagements_dir / f"{state.id}.json"
    path.write_text(
        json.dumps(
            {
                "id": state.id,
                "target": state.target,
                "status": state.status,
                "mode": getattr(state, "mode", "interactive"),
                "scan_id": getattr(state, "scan_id", None),
                "final_report": getattr(state, "final_report", None),
                "turns": state.turns,
                "transcript": state.transcript,
                "error": state.error,
                "created_at": state.created_at,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def get(engagement_id: str) -> EngagementState | None:
    if engagement_id in _store:
        return _store[engagement_id]
    settings = get_settings()
    path = settings.engagements_dir / f"{engagement_id}.json"
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    st = EngagementState(
        id=data["id"],
        target=data["target"],
        authorization_text="",
        status=data.get("status", "unknown"),
        mode=data.get("mode", "interactive"),
        scan_id=data.get("scan_id"),
        final_report=data.get("final_report"),
        turns=data.get("turns", 0),
        transcript=data.get("transcript", []),
        error=data.get("error"),
        created_at=data.get("created_at", ""),
    )
    _store[engagement_id] = st
    return st


def list_all() -> list[dict]:
    settings = get_settings()
    out = []
    for p in settings.engagements_dir.glob("*.json"):
        data = json.loads(p.read_text(encoding="utf-8"))
        out.append(
            {
                "id": data["id"],
                "target": data["target"],
                "status": data.get("status"),
                "mode": data.get("mode", "interactive"),
                "turns": data.get("turns"),
                "created_at": data.get("created_at"),
            }
        )
    return sorted(out, key=lambda x: x.get("created_at", ""), reverse=True)
