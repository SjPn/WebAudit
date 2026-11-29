"""Compare findings between two scans (regression / retest)."""

from __future__ import annotations

from typing import Any


def _fp(f: dict[str, Any]) -> str:
    ev = f.get("evidence") or {}
    url = str(ev.get("url") or ev.get("request_url") or "")
    param = str(ev.get("parameter") or ev.get("param") or "")
    return f"{f.get('category')}|{f.get('title')}|{url}|{param}".lower()


def compare_scans(
    baseline: list[dict[str, Any]],
    current: list[dict[str, Any]],
) -> dict[str, Any]:
    base_map = {_fp(f): f for f in baseline}
    cur_map = {_fp(f): f for f in current}
    base_keys, cur_keys = set(base_map), set(cur_map)
    common = base_keys & cur_keys

    changed: list[dict[str, Any]] = []
    triage_changed: list[dict[str, Any]] = []
    for k in common:
        b, c = base_map[k], cur_map[k]
        if b.get("severity") != c.get("severity"):
            changed.append(
                {
                    "fingerprint": k,
                    "title": c.get("title"),
                    "severity_before": b.get("severity"),
                    "severity_after": c.get("severity"),
                }
            )
        if b.get("triage_status") != c.get("triage_status"):
            triage_changed.append(
                {
                    "fingerprint": k,
                    "title": c.get("title"),
                    "triage_before": b.get("triage_status"),
                    "triage_after": c.get("triage_status"),
                }
            )

    resolved = [{**base_map[k], "closure_status": "fixed"} for k in sorted(base_keys - cur_keys)]
    new = [{**cur_map[k], "closure_status": "new"} for k in sorted(cur_keys - base_keys)]
    still_open = [
        {**cur_map[k], "closure_status": "still_open"}
        for k in sorted(common)
        if cur_map[k].get("triage_status") not in ("false_positive",)
    ]

    baseline_count = len(baseline)
    fixed_count = len(resolved)
    progress_pct = round(100 * fixed_count / baseline_count) if baseline_count else 0

    return {
        "new_findings": new,
        "resolved_findings": resolved,
        "still_open_findings": still_open,
        "severity_changes": changed,
        "triage_changes": triage_changed,
        "unchanged_count": len(common) - len(changed),
        "closure_progress": {
            "fixed_count": fixed_count,
            "new_count": len(new),
            "still_open_count": len(still_open),
            "baseline_count": baseline_count,
            "progress_pct": progress_pct,
        },
        "summary": (
            f"Исправлено: {fixed_count} ({progress_pct}%), новых: {len(new)}, "
            f"ещё открыто: {len(still_open)}, изменился severity: {len(changed)}"
        ),
    }
