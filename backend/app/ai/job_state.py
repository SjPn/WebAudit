"""In-memory AI analysis job progress (per scan)."""

from typing import Any

_jobs: dict[str, dict[str, Any]] = {}


def get_job(scan_id: str) -> dict[str, Any]:
    return _jobs.get(
        scan_id,
        {
            "status": "idle",
            "step": "",
            "detail": "",
            "progress": 0,
            "findings_done": 0,
            "findings_total": 0,
            "error": None,
        },
    )


def set_job(scan_id: str, **fields: Any) -> dict[str, Any]:
    current = get_job(scan_id)
    current.update(fields)
    _jobs[scan_id] = current
    return current


def clear_job(scan_id: str) -> None:
    _jobs.pop(scan_id, None)
