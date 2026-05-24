"""Immutable audit log for red team actions."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from webaudit_red.config import get_settings


def _log_path(engagement_id: str) -> Path:
    settings = get_settings()
    settings.audit_dir.mkdir(parents=True, exist_ok=True)
    return settings.audit_dir / f"{engagement_id}.jsonl"


def audit_log(engagement_id: str, action: str, detail: dict[str, Any] | None = None) -> None:
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "engagement_id": engagement_id,
        "action": action,
        "detail": detail or {},
    }
    path = _log_path(engagement_id)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
