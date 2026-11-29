"""Structured scan activity payloads for live feed and drill-down UI."""

from __future__ import annotations

from typing import Any

from app.scanners.types import ScanFinding

VERDICTS = frozenset({"secure", "vulnerable", "inconclusive", "info"})
RESULT_ROLES = frozenset({"summary", "progress", "probe", "finding"})


def activity_detail(
    *,
    module: str,
    step: str,
    command: str | None = None,
    http_method: str | None = None,
    url: str | None = None,
    verdict: str = "info",
    reasoning: str = "",
    steps: list[str] | None = None,
    request_summary: str | None = None,
    response_summary: str | None = None,
    reproduction: list[str] | None = None,
    result: dict[str, Any] | None = None,
    result_role: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Build a consistent `detail` object for ScanEvent rows.

    result_role:
      - summary — итог всей фазы модуля (после «завершён»)
      - progress — план/прогресс шага (fuzz по параметру, старт фазы)
      - probe — одна точечная проверка (путь, заголовок)
      - finding — сводка по одной находке
    """
    v = verdict if verdict in VERDICTS else "info"
    payload: dict[str, Any] = {
        "module": module,
        "step": step,
        "verdict": v,
        "reasoning": reasoning,
    }
    if command:
        payload["command"] = command
    if http_method:
        payload["http_method"] = http_method
    if url:
        payload["url"] = url
    if steps:
        payload["steps"] = steps
    if request_summary:
        payload["request_summary"] = request_summary
    if response_summary:
        payload["response_summary"] = response_summary
    if reproduction:
        payload["reproduction"] = reproduction
    if result:
        payload["result"] = result
    payload.update(extra)
    try:
        from app.knowledge.phase_playbooks import playbook_activity_extra

        payload.update(playbook_activity_extra(module))
    except ImportError:
        pass
    return payload


def activity_from_finding(
    sf: ScanFinding,
    *,
    module: str,
    step: str | None = None,
    command: str | None = None,
) -> dict[str, Any]:
    """Map a scanner finding to a rich activity detail blob."""
    ev = sf.evidence or {}
    url = ev.get("url") or ev.get("request_url")
    http_method = ev.get("method") or ("GET" if url else None)
    if not command and url and http_method:
        command = f"{http_method} {url}"

    sev = (sf.severity or "info").lower()
    if sf.confirmed and sev in ("critical", "high"):
        verdict = "vulnerable"
    elif sev in ("critical", "high", "medium"):
        verdict = "vulnerable"
    elif sev == "info" and sf.category in ("credential-test",):
        verdict = "info"
    else:
        verdict = "vulnerable" if sev in ("critical", "high", "medium") else "info"

    reasoning = sf.description
    if sf.confirmed:
        reasoning = f"[Confirmed] {reasoning}"

    response_parts: list[str] = []
    if ev.get("status") is not None:
        response_parts.append(f"HTTP {ev['status']}")
    if ev.get("content_length") is not None:
        response_parts.append(f"body {ev['content_length']} bytes")
    if ev.get("location"):
        response_parts.append(f"Location: {ev['location']}")

    return activity_detail(
        module=module,
        step=step or sf.title,
        command=command,
        http_method=http_method,
        url=str(url) if url else None,
        verdict=verdict,
        reasoning=reasoning,
        request_summary=command,
        response_summary=" · ".join(response_parts) if response_parts else None,
        reproduction=sf.reproduction_steps or None,
        result={
            "category": sf.category,
            "severity": sf.severity,
            "confirmed": sf.confirmed,
            "evidence": ev,
        },
        result_role="finding",
    )


def merge_detail(base: dict | None, activity: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base or {})
    merged.update(activity)
    return merged
