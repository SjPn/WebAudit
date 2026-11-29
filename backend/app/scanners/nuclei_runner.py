"""Nuclei template runner — host CLI or Kali sandbox fallback."""

from __future__ import annotations

import asyncio
import json
import shlex
import shutil

from app.config import get_settings
from app.logging_config import get_logger
from app.scanners.types import ScanFinding

logger = get_logger(__name__)


def _parse_nuclei_jsonl(stdout: str, target_url: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        name = item.get("info", {}).get("name") or item.get("template-id", "nuclei-finding")
        sev = (item.get("info", {}).get("severity") or "medium").lower()
        matched = item.get("matched-at") or item.get("host", target_url)
        findings.append(
            ScanFinding(
                title=f"[Nuclei] {name}",
                category="nuclei",
                severity=sev if sev in ("critical", "high", "medium", "low", "info") else "medium",
                description=(item.get("info", {}).get("description") or "")[:500],
                evidence={
                    "template": item.get("template-id"),
                    "matched_at": matched,
                    "type": item.get("type"),
                    "confirmed": True,
                },
                reproduction_steps=[f"nuclei -u {target_url} -t {item.get('template-id')}"],
                confirmed=True,
            )
        )
        if len(findings) >= 30:
            break
    return findings


async def _run_nuclei_subprocess(
    cmd: list[str],
    *,
    target_url: str,
    timeout: int,
) -> tuple[list[ScanFinding], int]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    out_text = (stdout or b"").decode("utf-8", errors="replace")
    findings = _parse_nuclei_jsonl(out_text, target_url)
    if not findings and (proc.returncode or 0) == 0:
        findings.append(
            ScanFinding(
                title="Nuclei completed — no template matches",
                category="nuclei",
                severity="info",
                description="Scan finished without critical/high/medium hits.",
                evidence={"target": target_url},
                confirmed=True,
            )
        )
    if not findings and stderr:
        logger.info("nuclei_stderr", text=stderr.decode("utf-8", errors="replace")[:300])
    return findings, proc.returncode or 0


async def _run_nuclei_sandbox(
    target_url: str,
    *,
    severity: str,
    timeout: int,
) -> list[ScanFinding]:
    from app.infra.bridge import sandbox_exec

    inner = (
        f"nuclei -u {shlex.quote(target_url)} -severity {shlex.quote(severity)} "
        f"-jsonl -silent -timeout 10 -rate-limit 30 2>&1"
    )
    # Cap sandbox wall time — docker exec without kill used to hang public-lab scans.
    result = await sandbox_exec(inner, timeout=min(int(timeout), 120))
    if result.get("error"):
        return [
            ScanFinding(
                title="Nuclei sandbox failed",
                category="nuclei",
                severity="info",
                description=result.get("error", "unknown"),
                evidence=result,
                confirmed=False,
            )
        ]
    stdout = result.get("stdout") or ""
    if "not found" in stdout.lower() or "command not found" in stdout.lower():
        return [
            ScanFinding(
                title="Nuclei not installed in sandbox",
                category="nuclei",
                severity="info",
                description="Rebuild: docker compose -f docker-compose.red.yml build red-sandbox",
                evidence=result,
                confirmed=False,
            )
        ]
    findings = _parse_nuclei_jsonl(stdout, target_url)
    if not findings and result.get("exit_code") == 0:
        findings.append(
            ScanFinding(
                title="Nuclei completed (sandbox) — no template matches",
                category="nuclei",
                severity="info",
                description="Kali sandbox run finished.",
                evidence={"target": target_url, "via": "docker"},
                confirmed=True,
            )
        )
    for f in findings:
        f.evidence = {**(f.evidence or {}), "runner": "sandbox"}
    return findings


async def run_nuclei(
    target_url: str,
    *,
    severity: str = "critical,high,medium",
    timeout: int = 300,
) -> list[ScanFinding]:
    cmd = [
        "nuclei",
        "-u",
        target_url,
        "-severity",
        severity,
        "-jsonl",
        "-silent",
        "-timeout",
        "10",
        "-rate-limit",
        "30",
    ]

    if shutil.which("nuclei"):
        try:
            findings, _ = await _run_nuclei_subprocess(cmd, target_url=target_url, timeout=timeout)
            return findings
        except asyncio.TimeoutError:
            return [
                ScanFinding(
                    title="Nuclei scan timed out",
                    category="nuclei",
                    severity="info",
                    description=f"Exceeded {timeout}s",
                    evidence={},
                    confirmed=False,
                )
            ]
        except Exception as e:
            return [
                ScanFinding(
                    title="Nuclei execution failed",
                    category="nuclei",
                    severity="info",
                    description=str(e),
                    evidence={},
                    confirmed=False,
                )
            ]

    settings = get_settings()
    if settings.infra_sandbox_enabled:
        try:
            return await _run_nuclei_sandbox(target_url, severity=severity, timeout=timeout)
        except asyncio.TimeoutError:
            return [
                ScanFinding(
                    title="Nuclei sandbox timed out",
                    category="nuclei",
                    severity="info",
                    description=f"Exceeded {timeout}s in Kali container",
                    evidence={},
                    confirmed=False,
                )
            ]

    return [
        ScanFinding(
            title="Nuclei not available",
            category="nuclei",
            severity="info",
            description=(
                "Install nuclei on the API host, or start webaudit-red-sandbox "
                "(docker compose -f docker-compose.red.yml up -d red-sandbox)."
            ),
            evidence={"hint": "https://github.com/projectdiscovery/nuclei"},
            confirmed=False,
        )
    ]
