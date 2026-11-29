"""Map sandbox tool results to scan activity detail (command + response for Live UI)."""

from __future__ import annotations

from typing import Any

from app.scanners.activity_detail import activity_detail

OUTPUT_MAX = 14_000


def sandbox_output_text(result: dict[str, Any]) -> str:
    parts: list[str] = []
    if result.get("error"):
        parts.append(f"[error] {result['error']}")
    if result.get("stderr"):
        parts.append(str(result["stderr"]))
    if result.get("stdout"):
        parts.append(str(result["stdout"]))
    text = "\n".join(parts).strip()
    return text[:OUTPUT_MAX] if text else "(пустой вывод)"


def infra_tool_activity(
    *,
    tool: str,
    command: str,
    result: dict[str, Any],
    step: str | None = None,
) -> dict[str, Any]:
    exit_code = result.get("exit_code")
    out = sandbox_output_text(result)
    verdict = "info"
    if exit_code not in (None, 0):
        verdict = "inconclusive"
    if result.get("error"):
        verdict = "inconclusive"
    return activity_detail(
        module="infra",
        step=step or f"{tool} completed",
        command=command,
        response_summary=out,
        verdict=verdict,
        reasoning=f"Kali sandbox · exit code {exit_code}",
        result={
            "kind": "infra",
            "tool": tool,
            "exit_code": exit_code,
            "container": result.get("container"),
            "target": result.get("target"),
        },
        result_role="probe",
        tool=tool,
        exit_code=exit_code,
    )
